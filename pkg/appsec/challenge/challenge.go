// Package challenge implements the AppSec WAF challenge mode: a PoW-gated
// landing page, a fingerprint collection bundle, and the surrounding key
// rotation + cookie machinery. This file holds the runtime orchestration
// (lifecycle, HTTP entry points, template rendering, hook plumbing) and
// delegates specialized concerns to sibling files in the same package:
//
//   - keyring.go / crypto.go / ticket.go — per-epoch HKDF keys, AES-GCM
//     cookie seal/unseal, ticket signing
//   - static_bundle.go                   — public fpscanner/JS bundle
//   - dynamic_module.go                  — sensitive per-epoch sign-key module
//   - obfuscator.go                      — wazero wrapper around the JS obfuscator
//   - fingerprint*.go                    — fingerprint wire shape + helpers + mismatch report
//   - config.go / secret.go              — YAML config + master-secret handling
package challenge

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/challenge/pb"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/cookie"
	"github.com/crowdsecurity/crowdsec/pkg/logging"
	log "github.com/sirupsen/logrus"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/cpu"
)

// Internal URL paths the challenge runtime intercepts. Bouncers MUST forward
// these to the WAF unmodified; they are served by the appsec dispatcher
// (pkg/appsec/appsec.go) rather than by the protected origin.
const (
	ChallengeJSPath        = "/crowdsec-internal/challenge/challenge.js"
	ChallengeSubmitPath    = "/crowdsec-internal/challenge/submit"
	ChallengePowWorkerPath = "/crowdsec-internal/challenge/pow-worker.js"
	ChallengeFPScannerPath = "/crowdsec-internal/challenge/fpscanner.js"
	// ChallengeCustomJSPath serves the custom detection script; see WithCustomJS.
	ChallengeCustomJSPath = "/crowdsec-internal/challenge/custom.js"
)

// Sentinel errors (reasons) returned by ValidateChallengeResponse.
var (
	ErrChallengeFields     = errors.New("missing required fields in challenge response")
	ErrChallengeTicket     = errors.New("invalid ticket in challenge response")
	ErrChallengeDifficulty = errors.New("challenge difficulty is impossible")
	ErrChallengePoW        = errors.New("invalid proof-of-work in challenge response")
	ErrChallengeHMAC       = errors.New("invalid HMAC in challenge response")
	ErrChallengePayload    = errors.New("invalid challenge response payload")
)

// ChallengeCookieName is the name of the sealed cookie carrying the
// successfully-validated fingerprint between requests.
const ChallengeCookieName = "__crowdsec_challenge"

// cryptoObfuscationPoolDefaultSize is how many obfuscations of the per-epoch
// key module to keep per live epoch. Each variant embeds the same key
// differently (per-visitor byte variance); default 1 keeps prior behavior.
const cryptoObfuscationPoolDefaultSize = 1

// defaultCookieTTL is the default challenge-cookie validity. Decoupled from the
// keyring window (enforced by not_after in the envelope), so cookies can
// outlive the per-epoch signing window without widening forgery exposure.
const defaultCookieTTL = 12 * time.Hour

// DefaultCustomJSTimeout is the wall-clock all detection hooks share when
// custom_js_timeout is unset. It is time the visitor spends on the challenge
// page, so it is deliberately short.
const DefaultCustomJSTimeout = 500 * time.Millisecond

// DefaultChallengeCSP is the Content-Security-Policy header used on the
// challenge page when the operator hasn't configured a custom one. Allows
// inline script/style (the challenge runtime injects both), blob workers
// (the PoW worker is loaded from a blob URL) and WebAssembly compilation
// (hub-shipped detection modules can use it).
const DefaultChallengeCSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src 'self' blob:;"

//go:embed challenge.html.tmpl
var htmlTemplate string

// challengeBlockTemplate is everything the challenge needs to run and to
// complete: the status API, the PoW parameters, the fingerprint scanner tag
// and the challenge module. It is rendered first and handed to the page
// template as {{.CrowdsecChallenge}}, so a custom page (Config.TemplatePath)
// only has to place that one action.
//
//go:embed challenge_block.html.tmpl
var challengeBlockTemplate string

// grantRedirectBody is the body of the 307 from GrantChallengeCookie — a no-JS
// fallback for HTTP clients that don't auto-follow Location. Static, so no
// per-request parsing is needed.
//
//go:embed grant_redirect.html.tmpl
var GrantRedirectBody string

// PowWorkerJS is the JavaScript PoW worker shipped to the browser at
// ChallengePowWorkerPath. Served as-is — obfuscation here would only slow
// down the per-visitor PoW loop without adding security value.
//
//go:embed pow-worker.js
var PowWorkerJS string

// ChallengeRuntime is the per-process state for the challenge mode: wazero
// instance, signing/cookie keys, obfuscation pools, fingerprint key
// rotation. One instance is shared across all appsec runners (see
// pkg/acquisition/modules/appsec/config.go). Construct via NewChallengeRuntime.
type ChallengeRuntime struct {
	r             wazero.Runtime
	obfuscatorMod wazero.CompiledModule

	// wasmMu keeps Close() from freeing wazero memory while ObfuscateJS is
	// still executing compiled WASM. ObfuscateJS holds RLock; Close() closes
	// closeCh (rejecting new calls), waits for preWarmDone, then acquires Lock
	// before closing r.
	wasmMu    sync.RWMutex
	closed    bool
	closeOnce sync.Once
	closeCh   chan struct{}

	// preWarmCancel stops the background dynamicModulePreWarmer and preWarmDone
	// closes when it exits. Both are nil when built withoutPreWarm (tests).
	preWarmCancel context.CancelFunc
	preWarmDone   chan struct{}

	// challengeCode is the build-time-obfuscated challenge crypto/glue code,
	// decompressed once at startup from initial_bundle.js.gz and injected inline
	// on every challenge page. Static for the life of the process (no runtime
	// re-obfuscation or pool); the sensitive per-epoch key module lives in
	// dynamic_module.go.
	challengeCode string

	// customJS is the concatenated detection script shipped through the hub.
	customJS string

	// customJSTimeout is the budget those hooks share, sent to the browser on
	// each challenge page.
	customJSTimeout time.Duration

	// customJSVersion is a digest of customJS. It is reported at startup so an
	// operator can tell which build of the shipped detections an engine is
	// actually running; it is not part of the script URL.
	customJSVersion string

	// customOverflowWarned latches the first cookie-overflow warning. Overflow is
	// a property of the deployment (a detector reporting too much), not of the
	// visitor, so warning per submission repeats it for every visitor.
	customOverflowWarned atomic.Bool

	powDifficulty int

	// keys derives per-epoch sign keys (per-challenge secret / PoW MAC HMACs)
	// and the long-lived master cookie key from the master secret. Routing all
	// HMAC/AEAD through it makes rotation a bookkeeping change; instances
	// sharing the secret + rotation interval derive identical keys.
	keys *KeyRing

	// cryptoPoolSize is how many obfuscations of the per-epoch key module to
	// keep per live epoch (per-visitor byte variance over the same key);
	// default 1.
	cryptoPoolSize int

	// dynamicModuleCache memoizes the obfuscated per-epoch key module variants
	// (epoch → cryptoPoolSize renderings); currentDynamicModule picks one at
	// random. dynamicModuleSF coalesces concurrent obfuscations for the same
	// epoch so a rotation thundering-herd pays at most one obfuscation latency
	// per slot, not N. The mutex guards only the map, never the obfuscation.
	dynamicModuleCache   map[int64][]string
	dynamicModuleCacheMu sync.RWMutex
	dynamicModuleSF      singleflight.Group

	// cookieTTL is how long a challenge cookie stays valid. Enforced by the
	// not_after stamp in the sealed envelope (crypto.go), not keyring eviction,
	// so it can exceed the per-epoch signing window.
	cookieTTL time.Duration

	// maxCookieLen is the size ceiling enforced when sealing and opening cookies
	// (crypto.go). Bounds the allocation derived from the attacker-influenced
	// fingerprint envelope. Defaults to MaxCookieLen (the browser limit).
	maxCookieLen int

	// cookieSameSiteNone issues the challenge and test cookies as
	// SameSite=None; Secure; Partitioned so the challenge works in a
	// cross-site iframe. False keeps SameSite=Lax.
	cookieSameSiteNone bool

	// htmlTpl is the challenge HTML page template (built-in, or the operator's
	// via Config.TemplatePath), parsed once and reused so GetChallengePage
	// doesn't re-parse per request.
	htmlTpl *template.Template

	// defaultTpl is the built-in page, kept even when htmlTpl is the operator's:
	// startup validation can't catch a template that only fails on some
	// request data, and a failed render must not let the request through.
	defaultTpl *template.Template

	// lastRenderFallbackWarn (unix nanos) rate-limits the fallback warning,
	// which would otherwise fire on every challenged request.
	lastRenderFallbackWarn atomic.Int64

	// blockTpl renders the {{.CrowdsecChallenge}} value injected into htmlTpl.
	blockTpl *template.Template

	// spent burns consumed per-challenge nonces (`r`) to enforce single-use and
	// eliminate replay (in-memory, single instance — see spent_set.go).
	spent *spentSet

	// logger is the component logger; its level is set at construction
	// (WithLogger / BuildOptions). All challenge logging routes through it so
	// `log_level` controls verbosity independently of the global logger.
	logger *log.Entry
}

// Option configures a ChallengeRuntime at construction time.
type Option func(*runtimeOptions)

// Field semantics mirror the YAML Config in config.go;
type runtimeOptions struct {
	masterSecret              []byte // must be >= minSecretBytes when non-nil
	rotationInterval          time.Duration
	maxLiveEpochs             int
	cookieTTL                 time.Duration
	maxCookieLen              int
	cookieSameSiteNone        bool
	cryptoObfuscationPoolSize int
	spentSetMaxEntries        int
	customJS                  string
	customJSTimeout           time.Duration
	logger                    *log.Entry // nil → default "challenge" sublogger
	// htmlTpl is the operator's challenge page (Config.TemplatePath), already
	// parsed and validated by BuildOptions. nil → the built-in page.
	htmlTpl *template.Template
	// skipPreWarm drops the constructor's synchronous obfuscation and the
	// background pre-warmer. Only withoutPreWarm (challenge_test.go) sets it.
	skipPreWarm bool
}

// WithCustomJS sets the hub-distributed detection script. Empty disables it.
func WithCustomJS(src string) Option {
	return func(o *runtimeOptions) {
		o.customJS = src
	}
}

// WithCustomJSTimeout sets the shared detection-hook budget; zero or negative
// is ignored, leaving DefaultCustomJSTimeout.
func WithCustomJSTimeout(d time.Duration) Option {
	return func(o *runtimeOptions) {
		o.customJSTimeout = d
	}
}

func WithLogger(logger *log.Entry) Option {
	return func(o *runtimeOptions) {
		o.logger = logger
	}
}

// log returns the component logger, defaulting to a standard "challenge"
// sublogger when unset (runtimes built directly in tests don't set it).
func (c *ChallengeRuntime) log() *log.Entry {
	if c.logger != nil {
		return c.logger
	}
	return logging.SubLogger(log.StandardLogger(), "challenge", 0)
}

// WithMasterSecret sets the long-lived shared secret (see Config.MasterSecret).
func WithMasterSecret(secret []byte) Option {
	return func(o *runtimeOptions) {
		o.masterSecret = secret
	}
}

// WithRotationInterval sets the per-epoch key rotation period (see Config.KeyRotationInterval).
func WithRotationInterval(d time.Duration) Option {
	return func(o *runtimeOptions) {
		o.rotationInterval = d
	}
}

// WithMaxLiveEpochs sets how many past epochs the keyring keeps accepting (see Config.MaxLiveEpochs).
func WithMaxLiveEpochs(n int) Option {
	return func(o *runtimeOptions) {
		o.maxLiveEpochs = n
	}
}

// WithCookieTTL sets challenge-cookie validity (see Config.CookieTTL); zero/negative is ignored.
func WithCookieTTL(ttl time.Duration) Option {
	return func(o *runtimeOptions) {
		if ttl > 0 {
			o.cookieTTL = ttl
		}
	}
}

// WithMaxCookieLen sets the cookie size ceiling (see Config.MaxCookieSize);
// zero/negative is ignored, leaving the MaxCookieLen default in effect.
func WithMaxCookieLen(n int) Option {
	return func(o *runtimeOptions) {
		if n > 0 {
			o.maxCookieLen = n
		}
	}
}

// WithCookieSameSiteNone switches the challenge cookies to
// SameSite=None; Secure; Partitioned (see Config.CookieSameSite).
func WithCookieSameSiteNone(enabled bool) Option {
	return func(o *runtimeOptions) {
		o.cookieSameSiteNone = enabled
	}
}

// WithCryptoObfuscationPoolSize sets the per-epoch sign-key obfuscation pool size
// (see Config.CryptoObfuscationPoolSize); values below 1 are ignored.
func WithCryptoObfuscationPoolSize(n int) Option {
	return func(o *runtimeOptions) {
		if n >= 1 {
			o.cryptoObfuscationPoolSize = n
		}
	}
}

// WithSpentSetMaxEntries caps the replay-protection LRU (see Config.SpentSetMaxEntries); values below 1 are ignored.
func WithSpentSetMaxEntries(n int) Option {
	return func(o *runtimeOptions) {
		if n >= 1 {
			o.spentSetMaxEntries = n
		}
	}
}

// WithHTMLTemplate replaces the built-in challenge page with an
// operator-supplied one (see Config.TemplatePath). The template must already be
// validated — use LoadPageTemplate; a nil template is ignored.
func WithHTMLTemplate(tpl *template.Template) Option {
	return func(o *runtimeOptions) {
		if tpl != nil {
			o.htmlTpl = tpl
		}
	}
}

// DifficultyFromLevel resolves a named level ("low", "medium", "high") to
// a PoW difficulty in leading zero bits. Case-insensitive.
func DifficultyFromLevel(level string) (int, error) {
	switch strings.ToLower(level) {
	case "disabled":
		return PowDifficultyDisabled, nil
	case "low":
		return PowDifficultyLow, nil
	case "medium":
		return PowDifficultyMedium, nil
	case "high":
		return PowDifficultyHigh, nil
	case "impossible":
		return PowDifficultyImpossible, nil
	default:
		return 0, fmt.Errorf("unknown challenge difficulty %q (expected disabled, low, medium, high, or impossible)", level)
	}
}

// Difficulty returns the current default PoW difficulty (in leading zero bits).
func (c *ChallengeRuntime) Difficulty() int {
	return c.powDifficulty
}

// SetDifficulty sets the default PoW difficulty from a named level.
func (c *ChallengeRuntime) SetDifficulty(level string) error {
	bits, err := DifficultyFromLevel(level)
	if err != nil {
		return err
	}

	c.powDifficulty = bits

	return nil
}

// NewChallengeRuntime builds and starts a ChallengeRuntime: it initializes the
// wazero runtime, decompresses the baked-in library bundle, derives the master
// secret + keyring, pre-warms the dynamic-module cache, and (if configured)
// spawns the background obfuscation refresher. Safe for concurrent use across
// all appsec runners. Pass WithXxx options to override defaults.
// compileObfuscatorModule decompresses the baked-in obfuscator WASM and
// compiles it for the given runtime. Pre-compiling lets each ObfuscateJS call
// merely instantiate the module instead of re-parsing the WASM bytes, which
// would otherwise cost ~4-5s per call. The decompressed bytes (~17MB) are not
// retained: the CompiledModule keeps what it needs, and decompressing again on
// the rare second call (a reload) costs ~100ms.
func compileObfuscatorModule(ctx context.Context, r wazero.Runtime) (wazero.CompiledModule, error) {
	zr, err := gzip.NewReader(bytes.NewReader(obfuscatorWasmGz))
	if err != nil {
		return nil, fmt.Errorf("failed to create gzip reader for obfuscator wasm: %w", err)
	}
	defer zr.Close()

	wasm, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("failed to decompress obfuscator wasm: %w", err)
	}

	compiledMod, err := r.CompileModule(ctx, wasm)
	if err != nil {
		return nil, fmt.Errorf("failed to compile obfuscator wasm module: %w", err)
	}

	return compiledMod, nil
}

// compilerSupported mimics the check performed by wazero for SSE4.1
// We cannot rely in wazero on the wazero check, as it is used to choose whether to use the compiler or interpreter mode
// If we force the compiler mode, and it's not supported, we will crash with SIGILL on the 1st instruction.
// Compiler mode is required as interpreter mode is way too slow for the obfuscation (measured as being at least 60 times slower)
func compilerSupported() error {
	switch runtime.GOARCH {
	case "arm64":
		return nil
	case "amd64":
		if !cpu.X86.HasSSE41 {
			return errors.New("CPU lacks SSE4.1")
		}

		return nil
	default:
		return fmt.Errorf("GOARCH %s has no wasm compiler backend", runtime.GOARCH)
	}
}

func newWazeroRuntime(ctx context.Context) (wazero.Runtime, error) {
	if err := compilerSupported(); err != nil {
		return nil, fmt.Errorf("wasm compiler mode unavailable: %w", err)
	}

	var r wazero.Runtime
	var err error

	func() {
		// wazero checks for executable memory, and panics if it cannot allocat it.
		// Catch the panic and return an error instead, so we can provide a more helpful message to the user.
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("failed to create wasm runtime in compiler mode: %v "+
					"(the kernel likely denied an executable memory mapping: check W^X hardening, seccomp or SELinux policy)", rec)
			}
		}()

		r = wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigCompiler())
	}()

	if err != nil {
		return nil, err
	}

	return r, nil
}

func NewChallengeRuntime(ctx context.Context, opts ...Option) (*ChallengeRuntime, error) {
	resolvedOpts := runtimeOptions{}
	for _, opt := range opts {
		opt(&resolvedOpts)
	}

	logger := resolvedOpts.logger
	if logger == nil {
		logger = logging.SubLogger(log.StandardLogger(), "challenge", 0)
	}

	secret := resolvedOpts.masterSecret
	if secret == nil {
		var err error
		secret, err = generateRandomSecret()
		if err != nil {
			return nil, err
		}
		logger.Warn("no master secret configured for the WAF challenge runtime; generated an ephemeral random secret. " +
			"Distributed (multi-WAF) deployments MUST configure a shared master_secret in the appsec config; " +
			"single-instance deployments will see outstanding challenge cookies invalidated on restart.")
	} else if len(secret) < minSecretBytes {
		return nil, fmt.Errorf("master secret is %d bytes; minimum is %d", len(secret), minSecretBytes)
	}

	rotationInterval := resolvedOpts.rotationInterval
	if rotationInterval == 0 {
		rotationInterval = keyringDefaultRotation
	}

	keys, err := NewKeyRing(secret, rotationInterval, resolvedOpts.maxLiveEpochs)
	if err != nil {
		return nil, fmt.Errorf("build challenge keyring: %w", err)
	}
	keys.logger = logger

	cookieTTL := resolvedOpts.cookieTTL
	if cookieTTL <= 0 {
		cookieTTL = defaultCookieTTL
	}

	customJSTimeout := resolvedOpts.customJSTimeout
	if customJSTimeout <= 0 {
		customJSTimeout = DefaultCustomJSTimeout
	}

	maxCookieLen := resolvedOpts.maxCookieLen
	if maxCookieLen <= 0 {
		maxCookieLen = MaxCookieLen
	}

	cryptoPoolSize := resolvedOpts.cryptoObfuscationPoolSize
	if cryptoPoolSize <= 0 {
		cryptoPoolSize = cryptoObfuscationPoolDefaultSize
	}

	spentSetMaxEntries := resolvedOpts.spentSetMaxEntries
	if spentSetMaxEntries <= 0 {
		spentSetMaxEntries = spentSetDefaultMaxEntries
	}

	r, err := newWazeroRuntime(ctx)
	if err != nil {
		return nil, err
	}

	// No need to keep the closer around, we can just close the runtime itself when stopping
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, r); err != nil {
		return nil, fmt.Errorf("failed to instantiate WASI: %w", err)
	}

	compiledMod, err := compileObfuscatorModule(ctx, r)
	if err != nil {
		return nil, err
	}

	// We use text/template instead of html/template because the data we send
	// is pretty much hardcoded and trusted; html/template would escape the JS
	// we inject. Parsed once here so GetChallengePage doesn't re-parse on
	// every request.
	defaultTpl, err := template.New("challenge").Parse(htmlTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse challenge html template: %w", err)
	}

	htmlTpl := resolvedOpts.htmlTpl
	if htmlTpl == nil {
		htmlTpl = defaultTpl
	}

	blockTpl, err := template.New("challenge_block").Parse(challengeBlockTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse challenge block template: %w", err)
	}

	challengeRuntime := &ChallengeRuntime{
		r:                  r,
		obfuscatorMod:      compiledMod,
		closeCh:            make(chan struct{}),
		powDifficulty:      defaultPowDifficulty,
		keys:               keys,
		cryptoPoolSize:     cryptoPoolSize,
		dynamicModuleCache: make(map[int64][]string),
		cookieTTL:          cookieTTL,
		maxCookieLen:       maxCookieLen,
		cookieSameSiteNone: resolvedOpts.cookieSameSiteNone,
		htmlTpl:            htmlTpl,
		defaultTpl:         defaultTpl,
		blockTpl:           blockTpl,
		spent:              newSpentSet(spentSetMaxEntries),
		customJSTimeout:    customJSTimeout,
		logger:             logger,
	}

	challengeRuntime.setCustomJS(resolvedOpts.customJS)

	// Load the build-time-obfuscated challenge code from the baked-in bundle so
	// we can serve immediately.
	if err := challengeRuntime.seedCacheFromInitialBundle(); err != nil {
		// Initial bundle missing/corrupt (e.g. `go generate` not run): fall back
		// to obfuscating the challenge code synchronously.
		logger.Warnf("failed to load baked-in initial challenge bundle (%v); falling back to synchronous generation", err)
		if err := challengeRuntime.generateAndCacheChallengeJS(ctx); err != nil {
			return nil, fmt.Errorf("failed to generate initial challenge bundle: %w", err)
		}
	}

	// Pre-warm the current epoch's dynamic module so the first GetChallengePage
	// doesn't pay the ~5s obfuscation cost on the request path. The background
	// pre-warmer then re-obfuscates on every rotation; it runs under a context
	// owned by Close() rather than the constructor ctx, so a reload (which
	// reuses the process ctx) can stop it — see Close().
	if !resolvedOpts.skipPreWarm {
		if _, err := challengeRuntime.currentDynamicModule(ctx); err != nil {
			return nil, fmt.Errorf("warm dynamic key module: %w", err)
		}

		challengeRuntime.startPreWarmer(ctx)
	}

	fields := log.Fields{
		"rotation_interval": rotationInterval,
		"cookie_ttl":        cookieTTL,
		"max_cookie_len":    maxCookieLen,
		"cookie_same_site":  challengeRuntime.cookieSameSite(),
		"pow_difficulty":    defaultPowDifficulty,
		"crypto_pool_size":  cryptoPoolSize,
	}

	// Only with a script loaded: the timeout bounds nothing without hooks, and an
	// empty version on every challenge-mode startup reads as a failed load.
	if challengeRuntime.customJS != "" {
		fields["custom_js_version"] = challengeRuntime.customJSVersion
		fields["custom_js_timeout"] = customJSTimeout
	}

	logger.WithFields(fields).Info("WAF challenge runtime initialized")

	return challengeRuntime, nil
}

func (c *ChallengeRuntime) startPreWarmer(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.preWarmCancel = cancel
	c.preWarmDone = done

	go func() {
		defer close(done)
		c.dynamicModulePreWarmer(runCtx)
	}()
}

func (c *ChallengeRuntime) Close(ctx context.Context) error {
	if c == nil || c.r == nil {
		return nil
	}

	// Stop the pre-warmer and reject new obfuscations before waiting for any
	// in-flight WASM execution to finish and closing the wazero runtime.
	if c.preWarmCancel != nil {
		c.preWarmCancel()
	}
	c.closeOnce.Do(func() {
		if c.closeCh != nil {
			close(c.closeCh)
		}
	})

	if c.preWarmDone != nil {
		<-c.preWarmDone
	}

	c.wasmMu.Lock()
	defer c.wasmMu.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true

	return c.r.Close(ctx)
}

// GetChallengePage renders the challenge HTML page with the given PoW difficulty.
// If difficulty is 0, the default difficulty is used.
func (c *ChallengeRuntime) GetChallengePage(ctx context.Context, userAgent string, difficulty int, page *PageOverrides) (string, error) {
	_ = userAgent

	if difficulty <= 0 {
		difficulty = c.powDifficulty
	}

	challengeCode := c.getChallengeCode()
	if challengeCode == "" {
		if err := c.generateAndCacheChallengeJS(ctx); err != nil {
			return "", fmt.Errorf("failed to generate challenge JS: %w", err)
		}
		challengeCode = c.getChallengeCode()
		if challengeCode == "" {
			return "", errors.New("challenge JS cache is empty")
		}
	}

	// Issuance is stateless (only submission is stateful — see the single-use
	// burn in ValidateChallengeResponse). `r` seeds the per-challenge secret
	// `s = HMAC(K_epoch, r)` the client derives from the obfuscated dynamic
	// module, so `s` never appears in plain HTML; the PoW MAC binds the salt to
	// `r`+ts so a client can't pick a favorable salt.
	ts := fmt.Sprintf("%d", time.Now().UnixNano())
	r, err := generateChallengeNonce()
	if err != nil {
		return "", err
	}
	powSalt, err := generatePowPrefix()
	if err != nil {
		return "", fmt.Errorf("generate PoW salt: %w", err)
	}
	powMAC := c.computePowMAC(powSalt, r, ts, difficulty)

	if c.log().Logger.IsLevelEnabled(log.DebugLevel) {
		issEpoch, issKey := c.keys.Current()
		c.log().WithFields(log.Fields{
			"r":          r,
			"epoch":      issEpoch,
			"k_epoch":    fmt.Sprintf("%x", issKey),
			"difficulty": difficulty,
		}).Debug("issued challenge")
	}

	// The challenge code only carries the hook registration; the dynamic module
	// carries the per-epoch K, so K never appears in plain HTML.
	dynamicModule, err := c.currentDynamicModule(ctx)
	if err != nil {
		return "", fmt.Errorf("build dynamic key module: %w", err)
	}

	if page == nil {
		page = &PageOverrides{}
	}

	data := c.newPageData(challengeCode, dynamicModule, difficulty, powSalt, powMAC, ts, r)
	page.addTo(data)

	var renderedBlock strings.Builder
	if err := c.blockTpl.Execute(&renderedBlock, data); err != nil {
		return "", fmt.Errorf("render challenge block: %w", err)
	}

	data["CrowdsecChallenge"] = renderedBlock.String()

	var renderedPage strings.Builder
	if err := c.htmlTpl.Execute(&renderedPage, data); err != nil {
		if c.htmlTpl == c.defaultTpl {
			return "", fmt.Errorf("render challenge page: %w", err)
		}

		c.warnRenderFallback(err)

		// Execute may have written part of the custom page already.
		renderedPage.Reset()
		if err := c.defaultTpl.Execute(&renderedPage, data); err != nil {
			return "", fmt.Errorf("render built-in challenge page: %w", err)
		}
	}
	return renderedPage.String(), nil
}

const renderFallbackWarnInterval = time.Minute

func (c *ChallengeRuntime) warnRenderFallback(err error) {
	now := time.Now().UnixNano()
	last := c.lastRenderFallbackWarn.Load()
	if now-last >= int64(renderFallbackWarnInterval) && c.lastRenderFallbackWarn.CompareAndSwap(last, now) {
		c.log().Warnf("custom challenge page failed to render, serving the built-in page instead (logged at most once per %s): %s", renderFallbackWarnInterval, err)
		return
	}
	c.log().Debugf("custom challenge page failed to render, serving the built-in page instead: %s", err)
}

// newPageData builds the template data shared by the challenge block and the
// page itself.
func (c *ChallengeRuntime) newPageData(challengeCode, dynamicModule string, difficulty int, powSalt, powMAC, ts, r string) map[string]interface{} {
	// Empty drops the script tag, rather than pointing every challenge page at
	// an empty file.
	customJSPath := ""
	if c.customJS != "" {
		customJSPath = ChallengeCustomJSPath
	}

	return map[string]interface{}{
		"JSChallenge":       challengeCode,
		"DynamicModule":     dynamicModule,
		"FPScannerPath":     ChallengeFPScannerPath,
		"CustomJSPath":      customJSPath,
		"CustomJSTimeoutMS": c.customJSTimeout.Milliseconds(),
		"TestCookieAttrs":   c.testCookieAttrs(),
		"PowDifficulty":     difficulty,
		"PowPrefix":         powSalt,
		"PowMAC":            powMAC,
		"Timestamp":         ts,
		"R":                 r,
	}
}

// zeroPageData is the render-path data with every value zeroed, so template
// validation (config.go) offers the same keys and types the real render does.
func zeroPageData() map[string]interface{} {
	data := (&ChallengeRuntime{}).newPageData("", "", 0, "", "", "", "")
	(&PageOverrides{}).addTo(data)

	return data
}

// ValidateChallengeResponse parses a submit POST and runs the full chain:
// freshness + PoW-salt authenticity + difficulty, PoW solution,
// the submission signature `sig` (keyed by the never-transmitted s = HMAC(K_epoch, r)),
// a single-use burn of `r` (replay protection),
// and fingerprint de-obfuscation. On success it returns the sealed
// cookie, decoded FingerprintData, and the proven PoW difficulty; failures
// return a generic error so the caller doesn't leak which stage failed.
func (c *ChallengeRuntime) ValidateChallengeResponse(request *http.Request, body []byte) (*cookie.AppsecCookie, FingerprintData, int, error) {
	vars, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, FingerprintData{}, 0, fmt.Errorf("%w: %w", ErrChallengePayload, err)
	}

	encryptedFingerprint := vars.Get("f")
	clientR := vars.Get("r")
	clientTS := vars.Get("ts")
	clientSig := vars.Get("sig")
	clientNonce := vars.Get("n")
	clientPowSalt := vars.Get("p")
	clientPowMAC := vars.Get("m")
	clientDifficultyStr := vars.Get("d")
	clientPath := vars.Get("u")

	if encryptedFingerprint == "" || clientR == "" || clientTS == "" || clientSig == "" || clientNonce == "" || clientPowSalt == "" || clientPowMAC == "" || clientDifficultyStr == "" || clientPath == "" {
		return nil, FingerprintData{}, 0, errors.New("missing required fields in challenge response")
	}

	// Override the request path so the WAF sees the original URL the client
	request.URL.Path = clientPath

	// The difficulty the client claims it solved. It is untrusted until the PoW
	// MAC (which binds it) is verified in verifyChallenge below. Bound to the
	// valid PoW range so a malformed value can't reach the PoW/seal logic.
	clientDifficulty, err := strconv.Atoi(clientDifficultyStr)
	if err != nil || clientDifficulty < PowDifficultyDisabled || clientDifficulty > PowDifficultyImpossible {
		return nil, FingerprintData{}, 0, errors.New("invalid ticket in challenge response")
	}

	// Server-issued `r` is a 16-byte nonce in hex (generateChallengeNonce):
	// exactly 32 hex chars. Reject other shapes early so a K_epoch holder can't
	// bloat the spent-set with oversized keys, and to keep the key space canonical.
	if _, err := hex.DecodeString(clientR); err != nil || len(clientR) != 32 {
		return nil, FingerprintData{}, 0, errors.New("invalid ticket in challenge response")
	}

	// Verify freshness + PoW-salt/difficulty authenticity and recover the
	// per-epoch sign key (stateless). Key knowledge is proven by `sig` below.
	signKey, ok := c.verifyChallenge(clientR, clientTS, clientPowSalt, clientPowMAC, clientDifficulty)
	if !ok {
		return nil, FingerprintData{}, 0, errors.New("invalid ticket in challenge response")
	}

	// Impossible difficulty is a deliberate hard-block: never accept anything.
	// clientDifficulty is now MAC-authenticated, so this enforces the difficulty
	// actually issued for this request, not the runtime-global default.
	if clientDifficulty >= PowDifficultyImpossible {
		return nil, FingerprintData{}, 0, ErrChallengeDifficulty
	}

	// Verify proof-of-work: SHA256(powSalt + nonce) must have required leading zero bits
	powHash := sha256.Sum256([]byte(clientPowSalt + clientNonce))
	if !hasLeadingZeroBits(powHash[:], clientDifficulty) {
		return nil, FingerprintData{}, 0, ErrChallengePoW
	}

	// Verify the submission signature sig = HMAC(s, r||ts||n||f), where the
	// secret s = HMAC(K_epoch, r) is never transmitted — a valid sig proves the
	// client derived s from the per-epoch key in the obfuscated dynamic module.
	s := deriveChallengeSecret(signKey, clientR)

	expectedSig := hmacSHA256Hex([]byte(s), []byte(clientR+clientTS+clientNonce+encryptedFingerprint))
	if !hmac.Equal([]byte(clientSig), []byte(expectedSig)) {
		return nil, FingerprintData{}, 0, errors.New("invalid HMAC in challenge response")
	}

	// Single-use: burn `r` (rejects replays). Done last so the spent-set only
	// grows on fully-valid submissions.
	if !c.spent.checkAndInsert(clientR, ticketAgeBackstop) {
		return nil, FingerprintData{}, 0, errors.New("challenge response already used")
	}

	obfKey := deriveFingerprintObfKey(s, clientR)

	fingerprint, err := deobfuscateFingerprint(obfKey, encryptedFingerprint)
	if err != nil {
		return nil, FingerprintData{}, 0, fmt.Errorf("failed to deobfuscate fingerprint: %w", err)
	}

	var fpData FingerprintData

	if err := json.Unmarshal([]byte(fingerprint), &fpData); err != nil {
		return nil, FingerprintData{}, 0, fmt.Errorf("%w: failed to unmarshal fingerprint data: %w", ErrChallengePayload, err)
	}

	// Debug diagnostic: a validated submission. Guarded so `k_epoch` (forgeable
	// signing material — DESIGN.md §2.1) is only formatted at debug.
	if c.log().Logger.IsLevelEnabled(log.DebugLevel) {
		c.log().WithFields(log.Fields{
			"r":       clientR,
			"epoch":   c.epochForTimestamp(clientTS),
			"k_epoch": fmt.Sprintf("%x", signKey),
			"fsid":    fpData.FSID,
			"is_bot":  fpData.FastBotDetection,
			"custom":  fpData.CustomKeys(),
		}).Debug("validated submission")
	}

	// Seal the difficulty the client actually proved (MAC-authenticated above),
	// so the next request's re-challenge check compares against real work and an
	// escalated per-request difficulty survives the cookie round-trip.
	envelope := &pb.ChallengeCookie{
		Fingerprint:   fpData.ToProto(),
		PowDifficulty: int32(clientDifficulty),
	}

	// Seal under the long-lived master cookie key. The embedded not_after makes
	// the server validity window exactly c.cookieTTL (independent of key
	// rotation); the browser Max-Age below matches so both expire together.
	notAfter := time.Now().Add(c.cookieTTL).Unix()
	cookieValue, err := sealCookieV0(envelope, c.keys.MasterCookieKey(), notAfter, 0, "", []byte(request.UserAgent()), c.maxCookieLen)

	// If the cookie is too large, try to drop custom detection as a last chance to fit it within the size limit.
	if errors.Is(err, ErrCookieTooLarge) && envelope.GetFingerprint().GetCustom() != nil {
		c.logCustomOverflow(&fpData)

		envelope.Fingerprint.Custom = nil
		cookieValue, err = sealCookieV0(envelope, c.keys.MasterCookieKey(), notAfter, 0, "", []byte(request.UserAgent()), c.maxCookieLen)
	}

	if err != nil {
		return nil, FingerprintData{}, 0, fmt.Errorf("failed to seal challenge cookie: %w", err)
	}

	return c.newChallengeCookie(request, c.cookieTTL, cookieValue), fpData, clientDifficulty, nil
}

// SealAllowlistCookie mints an allowlist-bypass cookie (no fingerprint, with
// the operator reason) so GrantChallengeCookie can let trusted bots skip the
// challenge UI while still hitting on_challenge rules via fingerprint.Allowlisted.
// not_after honors c.cookieTTL unless ttlOverride (>0) is given; reason is
// bounded by MaxAllowlistReasonLen (crypto.go).
func (c *ChallengeRuntime) SealAllowlistCookie(request *http.Request, reason string, ttlOverride *time.Duration) (*cookie.AppsecCookie, error) {
	if c == nil {
		return nil, errors.New("challenge runtime not initialized")
	}

	ttl := c.cookieTTL
	if ttlOverride != nil && *ttlOverride > 0 {
		ttl = *ttlOverride
	}

	notAfter := time.Now().Add(ttl).Unix()
	cookieValue, err := sealCookieV0(&pb.ChallengeCookie{}, c.keys.MasterCookieKey(), notAfter, cookieFlagAllowlisted, reason, []byte(request.UserAgent()), c.maxCookieLen)
	if err != nil {
		return nil, fmt.Errorf("failed to seal allowlist cookie: %w", err)
	}

	return c.newChallengeCookie(request, ttl, cookieValue), nil
}

func (c *ChallengeRuntime) cookieSameSite() string {
	if c.cookieSameSiteNone {
		return cookie.SameSiteNone
	}
	return cookie.SameSiteLax
}

// newChallengeCookie builds the challenge cookie with the configured SameSite
// mode. In None mode Secure is set regardless of request.URL.Scheme: behind a
// bouncer the scheme seen here is often http even when the browser is on https.
func (c *ChallengeRuntime) newChallengeCookie(request *http.Request, ttl time.Duration, value string) *cookie.AppsecCookie {
	ck := cookie.NewAppsecCookie(ChallengeCookieName).HttpOnly().Path("/").SameSite(c.cookieSameSite()).ExpiresIn(ttl).Value(value)
	if c.cookieSameSiteNone {
		return ck.Secure().Partitioned()
	}
	if request.URL.Scheme == "https" {
		ck = ck.Secure()
	}
	return ck
}

// testCookieAttrs are the attributes of the page's cookies-enabled probe. They
// must match the challenge cookie's, or the probe passes where the real cookie
// is then dropped.
func (c *ChallengeRuntime) testCookieAttrs() string {
	if c.cookieSameSiteNone {
		return "path=/; SameSite=None; Secure; Partitioned"
	}
	return "path=/; SameSite=Lax"
}

// CookieData bundles the decoded fingerprint with cookie-envelope metadata for
// re-challenge decisions. Allowlisted/AllowlistReason mark cookies minted by
// SealAllowlistCookie; they are zero for real-submission cookies.
type CookieData struct {
	Fingerprint     FingerprintData
	PowDifficulty   int
	Allowlisted     bool
	AllowlistReason string
}

// ValidCookie unseals and validates a challenge cookie: envelope (version,
// AES-GCM tag), not_after expiry, and UA-pinning (a stolen cookie is useless to
// a different client). On any failure (tampered/expired/UA-mismatch/unknown
// version) it returns an error and the caller should treat the request as
// cookieless.
func (c *ChallengeRuntime) ValidCookie(ck *http.Cookie, userAgent string) (*CookieData, error) {
	if ck == nil {
		return nil, errors.New("nil cookie")
	}

	envelope, err := openCookie(ck.Value, c.keys.MasterCookieKey(), []byte(userAgent), c.maxCookieLen)
	if err != nil {
		return nil, fmt.Errorf("invalid challenge cookie: %w", err)
	}

	return &CookieData{
		Fingerprint:     fingerprintDataFromProto(envelope.Envelope.GetFingerprint()),
		PowDifficulty:   int(envelope.Envelope.GetPowDifficulty()),
		Allowlisted:     envelope.Allowlisted,
		AllowlistReason: envelope.AllowlistReason,
	}, nil
}

// setCustomJS keeps the script and the digest reported for it in step.
func (c *ChallengeRuntime) setCustomJS(src string) {
	c.customJS = src
	c.customJSVersion = CustomJSVersion(src)
}

// CustomJS returns the detection script the dispatcher serves at
// ChallengeCustomJSPath, empty when none is loaded.
func (c *ChallengeRuntime) CustomJS() string {
	if c == nil {
		return ""
	}

	return c.customJS
}

// logCustomOverflow reports a dropped custom map. The first one is the operator's
// signal; the rest are the same deployment fact repeated once per visitor, so they
// go to debug. CustomKeys allocates, hence the level check.
func (c *ChallengeRuntime) logCustomOverflow(fpData *FingerprintData) {
	const msg = "custom detections do not fit in the cookie, dropped"

	if c.customOverflowWarned.CompareAndSwap(false, true) {
		c.log().WithField("custom", fpData.CustomKeys()).Warn(msg)

		return
	}

	if c.log().Logger.IsLevelEnabled(log.DebugLevel) {
		c.log().WithField("custom", fpData.CustomKeys()).Debug(msg)
	}
}
