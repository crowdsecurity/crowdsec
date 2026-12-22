package appsec

import (
	"context"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/challenge"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/cookie"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// requestCtxVar names the env variable expr.WithContext injects as the hidden
// first argument of helpers registered with expr.Function. Underscore-prefixed
// because it is wiring: rules never write it.
const requestCtxVar = "_request_ctx"

// parseLogVerbosity maps an optional expr-side verbosity argument
// ("minimal", "info", "verbose") to a FingerprintLogVerbosity. Empty /
// missing returns FingerprintLogInfo (the default tier). Unknown values
// emit a warning through the supplied logger and also fall back to
// FingerprintLogInfo so the surrounding action (reject / log) still
// takes effect — a typo in the verbosity arg shouldn't silently swallow
// the operator's reject.
func parseLogVerbosity(logger *log.Entry, verbosity []string) challenge.FingerprintLogVerbosity {
	if len(verbosity) == 0 {
		return challenge.FingerprintLogInfo
	}

	switch strings.ToLower(strings.TrimSpace(verbosity[0])) {
	case "", "info":
		return challenge.FingerprintLogInfo
	case "minimal":
		return challenge.FingerprintLogMinimal
	case "verbose":
		return challenge.FingerprintLogVerbose
	default:
		if logger != nil {
			logger.Warnf("unknown fingerprint log verbosity %q; falling back to info", verbosity[0])
		}

		return challenge.FingerprintLogInfo
	}
}

// parseChallengeCookieTTLArg interprets the optional TTL argument to the
// GrantChallengeCookie expr helper. Zero variadic args means "use the
// runtime default" and yields a nil override. A single non-empty string is
// parsed with time.ParseDuration (e.g. "1h", "30m"). More than one TTL
// argument or an unparseable value is reported as an error so hook authors
// get a precise diagnostic at evaluation time rather than a silent fallback.
func parseChallengeCookieTTLArg(ttl []string) (*time.Duration, error) {
	if len(ttl) == 0 {
		return nil, nil
	}
	if len(ttl) > 1 {
		return nil, fmt.Errorf("GrantChallengeCookie accepts at most one TTL argument, got %d", len(ttl))
	}
	if ttl[0] == "" {
		return nil, nil
	}
	d, err := time.ParseDuration(ttl[0])
	if err != nil {
		return nil, fmt.Errorf("invalid GrantChallengeCookie TTL %q: %w", ttl[0], err)
	}
	if d <= 0 {
		return nil, fmt.Errorf("GrantChallengeCookie TTL must be positive, got %s", d)
	}
	return &d, nil
}

func GetOnLoadEnv(w *AppsecRuntimeConfig) map[string]interface{} {
	return map[string]interface{}{
		"RemoveInBandRuleByID":         w.DisableInBandRuleByID,
		"RemoveInBandRuleByTag":        w.DisableInBandRuleByTag,
		"RemoveInBandRuleByName":       w.DisableInBandRuleByName,
		"RemoveOutBandRuleByID":        w.DisableOutBandRuleByID,
		"RemoveOutBandRuleByTag":       w.DisableOutBandRuleByTag,
		"RemoveOutBandRuleByName":      w.DisableOutBandRuleByName,
		"SetRemediationByTag":          w.SetActionByTag,
		"SetRemediationByID":           w.SetActionByID,
		"SetRemediationByName":         w.SetActionByName,
		"SetChallengeDifficulty":       w.SetChallengeDifficulty,
		"LoadAPISchemaWithName":        w.LoadAPISchemaWithName,
		"LoadAPISchemaWithOptions":     w.LoadAPISchemaWithOptions,
		"RegisterAPISchemaBodyDecoder": w.RegisterAPISchemaBodyDecoder,
		"SetMaxBodySize":               w.SetMaxBodySize,
		"SetBodySizeExceededAction":    w.SetBodySizeExceededAction,
		"SetBodyDecompression":         w.SetBodyDecompression,
		"SetArgumentsLimit":            w.SetArgumentsLimit,
	}
}

func GetPreEvalEnv(ctx context.Context, w *AppsecRuntimeConfig, state *AppsecRequestState, request *ParsedRequest) map[string]interface{} {
	env := map[string]interface{}{
		"IsInBand":                request.IsInBand,
		"IsOutBand":               request.IsOutBand,
		"req":                     request.HTTPRequest,
		"web_bot_auth":            state.WebBotAuthResult(),
		"hook_vars":               state.HookVars,
		"RemoveInBandRuleByID":    func(id int) error { return w.RemoveInbandRuleByID(state, id) },
		"RemoveInBandRuleByName":  func(name string) error { return w.RemoveInbandRuleByName(state, name) },
		"RemoveInBandRuleByTag":   func(tag string) error { return w.RemoveInbandRuleByTag(state, tag) },
		"RemoveOutBandRuleByID":   func(id int) error { return w.RemoveOutbandRuleByID(state, id) },
		"RemoveOutBandRuleByTag":  func(tag string) error { return w.RemoveOutbandRuleByTag(state, tag) },
		"RemoveOutBandRuleByName": func(name string) error { return w.RemoveOutbandRuleByName(state, name) },
		"DropRequest":             func(reason string) error { return w.DropRequest(state, request, reason) },
		"SkipProcessing":          func(reason string) error { return w.SkipProcessing(state, request, reason) },
		"SetChallengeBody":        func(body string) error { return w.SetChallengeBody(state, body) },
		"SetChallengeCookie":      func(cookie cookie.AppsecCookie) error { return w.SetChallengeCookie(state, cookie) },
		"SetRemediationByTag":     func(tag string, action string) error { return w.SetRequestActionByTag(state, tag, action) },
		"SetRemediationByID":      func(id int, action string) error { return w.SetRequestActionByID(state, id, action) },
		"SetRemediationByName":    func(name string, action string) error { return w.SetRequestActionByName(state, name, action) },
		"SetRemediation": func(action string) error {
			state.PendingAction = &action
			return nil
		},
		"SetReturnCode": func(code int) error {
			state.PendingHTTPCode = &code
			return nil
		},
		"AppsecCookie": cookie.NewAppsecCookie,
		// SendChallenge is intentionally not exposed in pre_eval: a challenge must
		// only be issued after in-band WAF evaluation. Referencing it here fails to
		// compile at config load.
		"SetChallengeDifficulty": func(level string) error {
			return w.SetChallengeDifficultyPerRequest(state, level)
		},
		"SetChallengeTitle":       state.ChallengePage.SetTitle,
		"SetChallengeMeta":        state.ChallengePage.SetMeta,
		"SetChallengeTemplateVar": state.ChallengePage.SetVar,
		"GrantChallengeCookie": func(reason string, ttl ...string) error {
			ttlOverride, err := parseChallengeCookieTTLArg(ttl)
			if err != nil {
				return err
			}
			return w.GrantChallengeCookie(state, request, reason, ttlOverride)
		},
		"fingerprint":             state.Fingerprint,
		"HasValidChallengeCookie": state.HasValidChallengeCookie,
		"ValidateRequestWithSchema": func(ref string) bool {
			return w.ValidateRequestWithSchema(ctx, state, request, ref)
		},
		"DisableBodyInspection":  func() error { return w.DisableBodyInspection(state) },
		"ProtocolErrors":         request.ProtocolErrorKinds(),
		"AllowProtocolError":     func(kind string) error { return w.AllowProtocolError(state, ProtocolErrorKind(kind)) },
		"ExemptFromChallenge":    func(reason string) error { return w.ExemptFromChallenge(state, request, reason) },
		requestCtxVar:            withRequestBinding(withScoreBinding(ctx, w, state), w, state, request),
		"SetRequestScore":        func(points int, category string) error { return w.SetRequestScore(state, points, category) },
		"RequestScore":           func() int { return state.RequestScore.Total() },
		"RequestScoreFor":        func(category string) int { return state.RequestScore.For(category) },
		"RequestScoreCategories": func() []string { return state.RequestScore.Categories() },
		"RequestScoreReasons":    func() []string { return state.RequestScore.Reasons() },
		"RequestScoreDetail":     func() string { return state.RequestScore.String() },
	}

	// Constants, so hooks write AllowProtocolError(ProtocolErrorMalformedURI) and a typo fails at load time.
	for name, kind := range protocolErrorKinds {
		env[name] = string(kind)
	}

	return env
}

func GetPostEvalEnv(ctx context.Context, w *AppsecRuntimeConfig, state *AppsecRequestState, request *ParsedRequest) map[string]interface{} {
	return map[string]interface{}{
		"IsInBand":     request.IsInBand,
		"IsOutBand":    request.IsOutBand,
		"DumpRequest":  request.DumpRequest,
		"req":          request.HTTPRequest,
		"web_bot_auth": state.WebBotAuthResult(),
		"SendChallenge": func() error {
			return w.SendChallenge(ctx, state, request)
		},
		"SetChallengeDifficulty": func(level string) error {
			return w.SetChallengeDifficultyPerRequest(state, level)
		},
		"SetChallengeTitle":       state.ChallengePage.SetTitle,
		"SetChallengeMeta":        state.ChallengePage.SetMeta,
		"SetChallengeTemplateVar": state.ChallengePage.SetVar,
		"GrantChallengeCookie": func(reason string, ttl ...string) error {
			ttlOverride, err := parseChallengeCookieTTLArg(ttl)
			if err != nil {
				return err
			}
			return w.GrantChallengeCookie(state, request, reason, ttlOverride)
		},
		"DumpFingerprint": func(label string) string {
			return DumpFingerprint(w.FingerprintDumpDir, label, state.Fingerprint, request)
		},
		"fingerprint":             state.Fingerprint,
		"hook_vars":               state.HookVars,
		"HasValidChallengeCookie": state.HasValidChallengeCookie,
		"ExemptFromChallenge":     func(reason string) error { return w.ExemptFromChallenge(state, request, reason) },
		requestCtxVar:             withScoreBinding(ctx, w, state),
		"SetRequestScore":         func(points int, category string) error { return w.SetRequestScore(state, points, category) },
		"RequestScore":            func() int { return state.RequestScore.Total() },
		"RequestScoreFor":         func(category string) int { return state.RequestScore.For(category) },
		"RequestScoreCategories":  func() []string { return state.RequestScore.Categories() },
		"RequestScoreReasons":     func() []string { return state.RequestScore.Reasons() },
		"RequestScoreDetail":      func() string { return state.RequestScore.String() },
	}
}

func GetOnChallengeEnv(ctx context.Context, w *AppsecRuntimeConfig, state *AppsecRequestState, request *ParsedRequest) map[string]interface{} {
	return map[string]interface{}{
		"req":          request.HTTPRequest,
		"web_bot_auth": state.WebBotAuthResult(),
		"IsInBand":     request.IsInBand,
		"fingerprint":  state.Fingerprint,
		"SendChallenge": func() error {
			return w.SendChallenge(ctx, state, request)
		},
		"SetRemediation": func(action string) error {
			state.PendingAction = &action
			return nil
		},
		"SetReturnCode": func(code int) error {
			state.PendingHTTPCode = &code
			return nil
		},
		"DropRequest":    func(reason string) error { return w.DropRequest(state, request, reason) },
		"SkipProcessing": func(reason string) error { return w.SkipProcessing(state, request, reason) },
		"SetChallengeDifficulty": func(level string) error {
			return w.SetChallengeDifficultyPerRequest(state, level)
		},
		"SetChallengeTitle":       state.ChallengePage.SetTitle,
		"SetChallengeMeta":        state.ChallengePage.SetMeta,
		"SetChallengeTemplateVar": state.ChallengePage.SetVar,

		// EvaluateMismatches: aggregate fingerprint mismatch report. First
		// call per request computes the report, caches it on state, and
		// emits one Debug log line + per-signal Prometheus counter bumps;
		// subsequent calls return the cached pointer so rules can chain
		// `.High() >= 1 && .Has("cdp")` without redoing the work.
		//
		// Atomic helpers (fingerprint.UAMobileMismatch,
		// fingerprint.AcceptLanguageMismatch(req),
		// fingerprint.TimezoneCountryMismatch(country)) are methods on
		// `fingerprint` and can still be called directly from rules.
		"EvaluateMismatches": func() *challenge.MismatchReport {
			return w.EvaluateMismatches(state, request)
		},
		requestCtxVar:            withScoreBinding(ctx, w, state),
		"SetRequestScore":        func(points int, category string) error { return w.SetRequestScore(state, points, category) },
		"RequestScore":           func() int { return state.RequestScore.Total() },
		"RequestScoreFor":        func(category string) int { return state.RequestScore.For(category) },
		"RequestScoreCategories": func() []string { return state.RequestScore.Categories() },
		"RequestScoreReasons":    func() []string { return state.RequestScore.Reasons() },
		"RequestScoreDetail":     func() string { return state.RequestScore.String() },
	}
}

// withRequestScore decorates a logger with the score that has accumulated.
func withRequestScore(logger *log.Entry, state *AppsecRequestState) *log.Entry {
	if state.RequestScore.Empty() {
		return logger
	}

	logger = logger.WithField("score", state.RequestScore.Total())

	if detail := state.RequestScore.String(); detail != "" {
		logger = logger.WithField("score_detail", detail)
	}

	return logger
}

// GetOnChallengeSubmitEnv is the env exposed to on_challenge_submit hooks.
// Deliberately narrow: the hook fires once during the challenge submission
// JSON response, so anything that would change the response shape
// (SendChallenge, SetRemediation, SetReturnCode, SetChallengeDifficulty,
// DropRequest) is intentionally omitted to avoid breaking the client-side
// JS handler. Operators wanting to escalate or block at the next request
// should do so via pre_eval.
func GetOnChallengeSubmitEnv(ctx context.Context, w *AppsecRuntimeConfig, state *AppsecRequestState, request *ParsedRequest) map[string]interface{} {
	return map[string]interface{}{
		"req":          request.HTTPRequest,
		"web_bot_auth": state.WebBotAuthResult(),
		"IsInBand":     request.IsInBand,
		"fingerprint":  state.Fingerprint,
		"RejectSubmission": func(reason string, verbosity ...string) error {
			if err := w.RejectSubmission(state, reason); err != nil {
				return err
			}
			// Emit the reject log immediately with the operator-chosen
			// verbosity. state.Fingerprint is populated at submit time
			// (set just before processHooks runs); LogRejected is
			// nil-safe so an unexpected nil here is a no-op rather than
			// a panic.
			state.Fingerprint.LogRejected(
				withRequestScore(w.requestLogger(state), state),
				log.InfoLevel,
				request.ClientIP,
				request.RemoteAddrNormalized,
				state.SubmissionRejection.Reason,
				"on_challenge_submit rejected",
				parseLogVerbosity(w.requestLogger(state), verbosity),
			)
			// Terminal: halt later on_challenge_submit rules so a `filter: "true"`
			// `LogAccepted` can't fire for an already-rejected submission.
			state.HooksHalted = true
			return nil
		},
		// Not terminal, unlike RejectSubmission: a later rule may still
		// reject, in which case the rejection alert replaces the flag one.
		"FlagSubmission": func(reason string, verbosity ...string) error {
			if err := w.FlagSubmission(state, reason); err != nil {
				return err
			}
			state.Fingerprint.LogRejected(
				withRequestScore(w.Logger, state),
				log.InfoLevel,
				request.ClientIP,
				request.RemoteAddrNormalized,
				state.SubmissionFlagReason,
				"on_challenge_submit flagged",
				parseLogVerbosity(w.Logger, verbosity),
			)
			return nil
		},
		// LogAccepted is intentionally exposed only here: per-request
		// cookie-validation acceptance is logged at Debug from the
		// internal ProcessOnChallengeRules path, so the only operator-
		// authored accept point is on a real challenge submission.
		"LogAccepted": func(msg string, verbosity ...string) error {
			state.Fingerprint.LogAccepted(
				withRequestScore(w.requestLogger(state), state),
				log.InfoLevel,
				request.ClientIP,
				request.RemoteAddrNormalized,
				msg,
				parseLogVerbosity(w.requestLogger(state), verbosity),
			)
			return nil
		},
		// In on_challenge_submit the response is the challenge-submit JSON
		// envelope the client is already awaiting; a 307 redirect would
		// break its state machine. Route to the inline variant that
		// attaches the cookie to the existing envelope.
		"GrantChallengeCookie": func(reason string, ttl ...string) error {
			ttlOverride, err := parseChallengeCookieTTLArg(ttl)
			if err != nil {
				return err
			}
			if err := w.GrantAllowlistCookieInline(state, request, reason, ttlOverride); err != nil {
				return err
			}
			// Terminal: halt later rules — the grant is final, and a following
			// rule could only overwrite the synthetic allowlist fingerprint.
			state.HooksHalted = true
			return nil
		},
		"EvaluateMismatches": func() *challenge.MismatchReport {
			return w.EvaluateMismatches(state, request)
		},
		"DumpFingerprint": func(label string) string {
			return DumpFingerprint(w.FingerprintDumpDir, label, state.Fingerprint, request)
		},
		requestCtxVar:            withScoreBinding(ctx, w, state),
		"SetRequestScore":        func(points int, category string) error { return w.SetRequestScore(state, points, category) },
		"RequestScore":           func() int { return state.RequestScore.Total() },
		"RequestScoreFor":        func(category string) int { return state.RequestScore.For(category) },
		"RequestScoreCategories": func() []string { return state.RequestScore.Categories() },
		"RequestScoreReasons":    func() []string { return state.RequestScore.Reasons() },
		"RequestScoreDetail":     func() string { return state.RequestScore.String() },
		"CancelAlert":            func() error { return w.CancelAlert(state) },
		"SendAlert":              func() error { return w.SendAlert(state) },
	}
}

func GetOnMatchEnv(ctx context.Context, w *AppsecRuntimeConfig, state *AppsecRequestState, request *ParsedRequest, evt pipeline.Event) map[string]interface{} {
	return map[string]interface{}{
		"evt":                     evt,
		"req":                     request.HTTPRequest,
		"web_bot_auth":            state.WebBotAuthResult(),
		"hook_vars":               state.HookVars,
		"IsInBand":                request.IsInBand,
		"IsOutBand":               request.IsOutBand,
		"SetRemediation":          func(action string) error { return w.SetAction(state, action) },
		"SetReturnCode":           func(code int) error { return w.SetHTTPCode(state, code) },
		"CancelEvent":             func() error { return w.CancelEvent(state) },
		"SendEvent":               func() error { return w.SendEvent(state) },
		"CancelAlert":             func() error { return w.CancelAlert(state) },
		"SendAlert":               func() error { return w.SendAlert(state) },
		"DumpRequest":             request.DumpRequest,
		"SetChallengeBody":        func(body string) error { return w.SetChallengeBody(state, body) },
		"SetChallengeCookie":      func(cookie cookie.AppsecCookie) error { return w.SetChallengeCookie(state, cookie) },
		"AppsecCookie":            cookie.NewAppsecCookie,
		"ExemptFromChallenge":     func(reason string) error { return w.ExemptFromChallenge(state, request, reason) },
		"HasValidChallengeCookie": state.HasValidChallengeCookie,
		requestCtxVar:             withScoreBinding(ctx, w, state),
		"SetRequestScore":         func(points int, category string) error { return w.SetRequestScore(state, points, category) },
		"RequestScore":            func() int { return state.RequestScore.Total() },
		"RequestScoreFor":         func(category string) int { return state.RequestScore.For(category) },
		"RequestScoreCategories":  func() []string { return state.RequestScore.Categories() },
		"RequestScoreReasons":     func() []string { return state.RequestScore.Reasons() },
		"RequestScoreDetail":      func() string { return state.RequestScore.String() },
	}
}
