package webbotauth

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	chatgptDir = "https://chatgpt.com/.well-known/http-message-signatures-directory"
	googleDir  = "https://agent.bot.goog/.well-known/http-message-signatures-directory"
)

var testNow = time.Unix(1_800_000_000, 0)

type fakeKeys map[string]KeyMatch

func (f fakeKeys) Lookup(dirURL, keyid string) (KeyMatch, bool) {
	m, ok := f[dirURL+" "+keyid]
	return m, ok
}

func (f fakeKeys) Empty() bool { return len(f) == 0 }

type testBot struct {
	priv  ed25519.PrivateKey
	key   *Key
	entry *Entry
}

func newTestBot(t *testing.T, name, dir string, extra map[string]any) testBot {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwk := jwkOf(t, pub)
	maps.Copy(jwk, extra)

	key, _, err := ParseJWK(mustJSON(t, jwk))
	require.NoError(t, err)

	return testBot{priv: priv, key: key, entry: &Entry{Name: name, URL: dir, Labels: []string{"ai-agent"}}}
}

func (b testBot) register(keys fakeKeys) {
	keys[b.entry.URL+" "+b.key.Thumbprint] = KeyMatch{Entry: b.entry, Key: b.key}
}

// sign adds one signature to r. covered is the inner list without parameters.
func (b testBot) sign(t *testing.T, r *RequestView, label, covered, params string) {
	t.Helper()
	b.signWith(t, r, label, covered, params, formEncode)
}

func (b testBot) signWith(t *testing.T, r *RequestView, label, covered, params string, enc queryEncoder) {
	t.Helper()

	input := fmt.Sprintf("%s;%s", covered, params)
	il := mustInnerList(t, input)

	base, err := buildSignatureBase(il, requestComponent(r, enc))
	require.NoError(t, err)

	sig := ed25519.Sign(b.priv, base)
	r.Header.Add("Signature-Input", label+"="+input)
	r.Header.Add("Signature", label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
}

func baseParams(keyid string) string {
	return fmt.Sprintf(`created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`, testNow.Unix()-10, testNow.Unix()+300, keyid)
}

func newRequest(agents string) *RequestView {
	h := http.Header{}
	if agents != "" {
		h.Set("Signature-Agent", agents)
	}

	return &RequestView{Method: "GET", Authority: "shop.example", RequestTarget: "/cart", Header: h, BodyComplete: true}
}

func defaultSettings(t *testing.T) Settings {
	t.Helper()

	s, err := (*Config)(nil).Settings()
	require.NoError(t, err)

	return s
}

const covered = `("@authority" "signature-agent";key="sig1")`

func TestVerify(t *testing.T) {
	bot := newTestBot(t, "chatgpt", chatgptDir, nil)
	alias := newTestBot(t, "google-agent", googleDir, map[string]any{"kid": "short-label"})
	expired := newTestBot(t, "old", "https://old.example/keys", map[string]any{"exp": testNow.Unix() - 1})

	keys := fakeKeys{}
	bot.register(keys)
	expired.register(keys)
	keys[googleDir+" short-label"] = KeyMatch{Entry: alias.entry, Key: alias.key, ViaKid: true}

	agent := `sig1="` + chatgptDir + `"`
	nowSec := testNow.Unix()

	// Rows without build send one "sig1" signature from bot; agent, covered and params
	// default to agent, covered and baseParams, and extra is appended to the params.
	tests := []struct {
		name       string
		agent      string
		covered    string
		params     string
		extra      string
		build      func(t *testing.T) *RequestView
		settings   func(*Settings)
		wantStatus string
		wantReason string
		check      func(t *testing.T, res *Result)
	}{
		{
			name:       "no signature",
			build:      func(*testing.T) *RequestView { return newRequest("") },
			wantStatus: StatusNone,
		},
		{
			name:       "signature for another purpose",
			params:     fmt.Sprintf(`created=%d;keyid=%q;tag="other"`, nowSec, bot.key.Thumbprint),
			wantStatus: StatusNone,
		},
		{
			name:       "valid",
			wantStatus: StatusValid,
			check: func(t *testing.T, res *Result) {
				require.Equal(t, []string{"chatgpt"}, res.Names)
				require.Equal(t, []string{"ai-agent"}, res.Labels)
				require.Equal(t, chatgptDir, res.Signatures[0].Directory)
			},
		},
		{
			name: "relabeled by an intermediary",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				bot.sign(t, r, "proxy7", covered, baseParams(bot.key.Thumbprint))
				return r
			},
			wantStatus: StatusValid,
		},
		{
			name: "signed for another host",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				bot.sign(t, r, "sig1", covered, baseParams(bot.key.Thumbprint))
				r.Authority = "other.example"
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonBadSignature,
		},
		{
			name: "malformed Signature-Input",
			build: func(*testing.T) *RequestView {
				r := newRequest(agent)
				r.Header.Set("Signature-Input", "sig1=(((")
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonMalformedHeader,
		},
		{
			name: "Signature member missing",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				bot.sign(t, r, "sig1", covered, baseParams(bot.key.Thumbprint))
				r.Header.Del("Signature")
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonMissingSignature,
		},
		{
			name:       "expires missing",
			params:     fmt.Sprintf(`created=%d;keyid=%q;tag="web-bot-auth"`, nowSec, bot.key.Thumbprint),
			wantStatus: StatusInvalid, wantReason: ReasonMissingParameter,
		},
		{
			name:       "expired",
			params:     fmt.Sprintf(`created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`, nowSec-300, nowSec-61, bot.key.Thumbprint),
			wantStatus: StatusInvalid, wantReason: ReasonExpired,
		},
		{
			name: "no Signature-Agent header",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				bot.sign(t, r, "sig1", covered, baseParams(bot.key.Thumbprint))
				r.Header.Del("Signature-Agent")
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonMissingSignatureAgent,
		},
		{
			name:       "bare-string Signature-Agent, as OpenAI sends it",
			agent:      `"https://chatgpt.com"`,
			covered:    `("@authority" "@method" "@path" "signature-agent")`,
			wantStatus: StatusValid,
		},
		{
			name:       "bare-string Signature-Agent not covered as a whole",
			agent:      `"` + chatgptDir + `"`,
			covered:    `("@authority" "@path")`,
			wantStatus: StatusInvalid, wantReason: ReasonMissingSignatureAgent,
		},
		{
			name:       "bare-string Signature-Agent with parameters",
			agent:      `"` + chatgptDir + `";type=jwks_uri`,
			covered:    `("@authority" "signature-agent")`,
			wantStatus: StatusUnsupported, wantReason: ReasonSignatureAgentParams,
		},
		{
			name: "unquoted Signature-Agent URL",
			build: func(t *testing.T) *RequestView {
				r := newRequest(chatgptDir)
				r.Header.Add("Signature-Input", "sig1="+`("@authority" "signature-agent");`+baseParams(bot.key.Thumbprint))
				r.Header.Add("Signature", "sig1=:AAAA:")
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonMalformedHeader,
		},
		{
			name:       "Signature-Agent member with parameters",
			agent:      agent + ";x=1",
			wantStatus: StatusUnsupported, wantReason: ReasonSignatureAgentParams,
		},
		{
			name:       "Signature-Agent not covered",
			covered:    `("@authority")`,
			wantStatus: StatusInvalid, wantReason: ReasonMissingSignatureAgent,
		},
		{
			name:       "two covered agents, neither the label",
			agent:      `a="` + chatgptDir + `", b="` + googleDir + `"`,
			covered:    `("@authority" "signature-agent";key="a" "signature-agent";key="b")`,
			wantStatus: StatusInvalid, wantReason: ReasonAmbiguousAgent,
		},
		{
			name:       "authority not covered",
			covered:    `("@path" "signature-agent";key="sig1")`,
			wantStatus: StatusInvalid, wantReason: ReasonMissingAuthority,
		},
		{
			name: "hop header covered",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				r.Header.Set("Content-Length", "0")
				hop := `("@authority" "signature-agent";key="sig1" "content-length")`
				r.Header.Add("Signature-Input", "sig1="+hop+";"+baseParams(bot.key.Thumbprint))
				r.Header.Add("Signature", "sig1=:AAAA:")
				return r
			},
			wantStatus: StatusUnsupported, wantReason: ReasonUnsupportedComponent,
		},
		{
			name:       "unregistered directory",
			agent:      `sig1="https://unknown.example/keys"`,
			wantStatus: StatusUnknownKey, wantReason: ReasonUnknownKey,
		},
		{
			name:       "registered key under another directory",
			agent:      `sig1="` + googleDir + `"`,
			wantStatus: StatusUnknownKey, wantReason: ReasonUnknownKey,
		},
		{
			name:       "bare origin resolves to its well-known directory",
			agent:      `sig1="https://chatgpt.com"`,
			wantStatus: StatusValid,
		},
		{
			name:       "only a bare origin falls back to the well-known directory",
			agent:      `sig1="https://chatgpt.com/keys"`,
			wantStatus: StatusUnknownKey, wantReason: ReasonUnknownKey,
		},
		{
			name: "key past its JWK exp",
			build: func(t *testing.T) *RequestView {
				r := newRequest(`sig1="https://old.example/keys"`)
				expired.sign(t, r, "sig1", covered, baseParams(expired.key.Thumbprint))
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonKeyNotValidNow,
		},
		{
			name:       "alg disagrees with the key",
			extra:      `;alg="rsa-pss-sha512"`,
			wantStatus: StatusInvalid, wantReason: ReasonAlgorithmMismatch,
		},
		{
			name:       "HMAC is not supported",
			extra:      `;alg="hmac-sha256"`,
			wantStatus: StatusUnsupported, wantReason: ReasonUnsupportedAlgorithm,
		},
		{
			name: "kid alias stays valid, flagged",
			build: func(t *testing.T) *RequestView {
				r := newRequest(`sig1="` + googleDir + `"`)
				alias.sign(t, r, "sig1", covered, baseParams("short-label"))
				return r
			},
			wantStatus: StatusValid,
			check: func(t *testing.T, res *Result) {
				require.Equal(t, ReasonNonConformantKeyID, res.Signatures[0].Reason)
			},
		},
		{
			name: "one valid, one unknown: not valid, no names",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent + `, sig2="https://unknown.example/keys"`)
				bot.sign(t, r, "sig1", covered, baseParams(bot.key.Thumbprint))
				bot.sign(t, r, "sig2", `("@authority" "signature-agent";key="sig2")`, baseParams(bot.key.Thumbprint))
				return r
			},
			wantStatus: StatusUnknownKey, wantReason: ReasonUnknownKey,
			check: func(t *testing.T, res *Result) {
				require.Empty(t, res.Names)
				require.Len(t, res.Signatures, 2)
				require.Equal(t, StatusValid, res.Signatures[0].Status)
			},
		},
		{
			name: "invalid outranks unsupported",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				bot.sign(t, r, "sig1", covered, baseParams(bot.key.Thumbprint)+`;alg="hmac-sha256"`)
				bot.sign(t, r, "sig2", `("@authority" "signature-agent";key="sig1")`, baseParams(bot.key.Thumbprint))
				r.Authority = "other.example"
				return r
			},
			wantStatus: StatusInvalid, wantReason: ReasonBadSignature,
		},
		{
			name: "two bots, names sorted",
			build: func(t *testing.T) *RequestView {
				r := newRequest(`sig1="` + googleDir + `", sig2="` + chatgptDir + `"`)
				alias.sign(t, r, "sig1", covered, baseParams("short-label"))
				bot.sign(t, r, "sig2", `("@authority" "signature-agent";key="sig2")`, baseParams(bot.key.Thumbprint))
				return r
			},
			wantStatus: StatusValid,
			check: func(t *testing.T, res *Result) {
				require.Equal(t, []string{"chatgpt", "google-agent"}, res.Names)
				require.Equal(t, []string{"ai-agent"}, res.Labels)
			},
		},
		{
			name: "signatures past the cap spoil the result",
			build: func(t *testing.T) *RequestView {
				r := newRequest(agent)
				bot.sign(t, r, "sig1", covered, baseParams(bot.key.Thumbprint))
				bot.sign(t, r, "sig2", covered, baseParams(bot.key.Thumbprint))
				return r
			},
			settings:   func(s *Settings) { s.MaxSignatures = 1 },
			wantStatus: StatusUnsupported, wantReason: ReasonTooManySignatures,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := defaultSettings(t)
			if tc.settings != nil {
				tc.settings(&s)
			}

			build := tc.build
			if build == nil {
				build = func(t *testing.T) *RequestView {
					r := newRequest(cmp.Or(tc.agent, agent))
					bot.sign(t, r, "sig1", cmp.Or(tc.covered, covered), cmp.Or(tc.params, baseParams(bot.key.Thumbprint))+tc.extra)
					return r
				}
			}

			res := NewVerifier(s, keys).Verify(build(t), testNow)
			require.Equal(t, tc.wantStatus, res.Status, "reason %q", res.Reason)
			require.Equal(t, tc.wantReason, res.Reason)

			if tc.check != nil {
				tc.check(t, res)
			}
		})
	}
}

func TestCheckTime(t *testing.T) {
	nowSec := testNow.Unix()

	tests := []struct {
		name             string
		created, expires int64
		maxLifetime      time.Duration
		want             string
	}{
		{"created beyond the skew", nowSec + 61, nowSec + 300, 0, ReasonNotYetValid},
		{"created within the skew", nowSec + 60, nowSec + 300, 0, ""},
		{"expired beyond the skew", nowSec - 300, nowSec - 61, 0, ReasonExpired},
		{"lifetime beyond max_lifetime", nowSec - 3600, nowSec + 3600, 30 * time.Minute, ReasonExpired},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := defaultSettings(t)
			if tc.maxLifetime != 0 {
				s.MaxLifetime = tc.maxLifetime
			}

			require.Equal(t, tc.want, NewVerifier(s, fakeKeys{}).checkTime(testNow, tc.created, tc.expires))
		})
	}
}

func TestVerifyBody(t *testing.T) {
	bot := newTestBot(t, "chatgpt", chatgptDir, nil)
	keys := fakeKeys{}
	bot.register(keys)

	body := []byte(`{"q":"buy"}`)
	sum := sha256.Sum256(body)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	withDigest := `("@authority" "signature-agent";key="sig1" "content-digest")`

	signed := func(t *testing.T, received []byte, complete bool) *RequestView {
		r := newRequest(`sig1="` + chatgptDir + `"`)
		r.Method = "POST"
		r.Header.Set("Content-Digest", digest)
		r.Body, r.BodyComplete = received, complete
		bot.sign(t, r, "sig1", withDigest, baseParams(bot.key.Thumbprint))

		return r
	}

	tests := []struct {
		name        string
		received    []byte
		complete    bool
		unavailable string
		wantStatus  string
		wantReason  string
		wantBound   bool
	}{
		{name: "matching body", received: body, complete: true, wantStatus: StatusValid, wantBound: true},
		{name: "tampered body", received: []byte(`{"q":"sell"}`), complete: true, wantStatus: StatusInvalid, wantReason: ReasonDigestMismatch},
		{name: "truncated body, default", received: body[:4], wantStatus: StatusInvalid, wantReason: ReasonBodyUnavailable},
		{name: "truncated body, unsupported", received: body[:4], unavailable: UnavailableBodyUnsupported, wantStatus: StatusUnsupported, wantReason: ReasonBodyUnavailable},
		{name: "truncated body, ignored", received: body[:4], unavailable: UnavailableBodyIgnore, wantStatus: StatusValid},
		{name: "empty body may not have been forwarded", received: nil, complete: true, wantStatus: StatusInvalid, wantReason: ReasonBodyUnavailable},
		{name: "empty body, ignored", received: nil, complete: true, unavailable: UnavailableBodyIgnore, wantStatus: StatusValid},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := defaultSettings(t)
			if tc.unavailable != "" {
				s.UnavailableBody = tc.unavailable
			}

			res := NewVerifier(s, keys).Verify(signed(t, tc.received, tc.complete), testNow)
			require.Equal(t, tc.wantStatus, res.Status, "reason %q", res.Reason)
			require.Equal(t, tc.wantReason, res.Reason)
			require.Equal(t, tc.wantBound, res.Signatures[0].BodyBound)
		})
	}
}

func TestVerifyQueryParamEncodings(t *testing.T) {
	bot := newTestBot(t, "chatgpt", chatgptDir, nil)
	keys := fakeKeys{}
	bot.register(keys)

	withQuery := `("@authority" "signature-agent";key="sig1" "@query-param";name="z" "@query-param";name="s")`

	tests := []struct {
		name       string
		enc        queryEncoder
		sentQuery  string
		wantStatus string
	}{
		{name: "form-urlencoded set", enc: formEncode, sentQuery: "z=~&s=*", wantStatus: StatusValid},
		{name: "encodeURIComponent, as Cloudflare signs", enc: uriComponentEncode, sentQuery: "z=~&s=*", wantStatus: StatusValid},
		{name: "value changed after signing", enc: uriComponentEncode, sentQuery: "z=~&s=**", wantStatus: StatusInvalid},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRequest(`sig1="` + chatgptDir + `"`)
			r.RequestTarget = "/s?z=~&s=*"
			bot.signWith(t, r, "sig1", withQuery, baseParams(bot.key.Thumbprint), tc.enc)
			r.RequestTarget = "/s?" + tc.sentQuery

			res := NewVerifier(defaultSettings(t), keys).Verify(r, testNow)
			require.Equal(t, tc.wantStatus, res.Status, "reason %q", res.Reason)
		})
	}
}
