package appsec

import (
	"bytes"
	"testing"
	"time"

	"github.com/expr-lang/expr"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/cwhub"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func TestNewParsedRequestReceivedBody(t *testing.T) {
	logger := log.WithField("test", "received-body")

	payload := []byte("a=1&b=2")
	gz := compressGzip(t, payload)
	long := bytes.Repeat([]byte("x"), 200)

	tests := []struct {
		name          string
		body          []byte
		encoding      []string
		noDigest      bool
		settings      BodySettings
		wantReceived  []byte
		wantPartial   bool
		wantInspected []byte
	}{
		{
			name:          "plain body is received as inspected",
			body:          payload,
			settings:      BodySettings{MaxSize: 1024, Decompress: true},
			wantReceived:  payload,
			wantInspected: payload,
		},
		{
			name:          "gzip body keeps the compressed bytes for the digest",
			body:          gz,
			encoding:      []string{"gzip"},
			settings:      BodySettings{MaxSize: 1024, Decompress: true},
			wantReceived:  gz,
			wantInspected: payload,
		},
		{
			name:          "without a Content-Digest the compressed bytes are not kept",
			body:          gz,
			encoding:      []string{"gzip"},
			noDigest:      true,
			settings:      BodySettings{MaxSize: 1024, Decompress: true},
			wantInspected: payload,
		},
		{
			name:          "partial action keeps a prefix, flagged partial",
			body:          long,
			settings:      BodySettings{MaxSize: 64, Action: BodySizeActionPartial},
			wantReceived:  long[:64],
			wantPartial:   true,
			wantInspected: long[:64],
		},
		{
			name:        "dropped oversize body is partial, not an empty body",
			body:        long,
			settings:    BodySettings{MaxSize: 64, Action: BodySizeActionDrop},
			wantPartial: true,
		},
		{
			name:        "allowed oversize body is partial, not an empty body",
			body:        long,
			settings:    BodySettings{MaxSize: 64, Action: BodySizeActionAllow},
			wantPartial: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := makeTestRequest(t, tc.body)
			r.Header["Content-Encoding"] = tc.encoding

			if !tc.noDigest {
				r.Header.Set("Content-Digest", "sha-256=:AAAA:")
			}

			parsed, err := NewParsedRequestFromRequest(r, logger, tc.settings)
			require.NoError(t, err)

			require.Equal(t, tc.wantReceived, parsed.ReceivedBody)
			require.Equal(t, tc.wantPartial, parsed.ReceivedPartial)
			require.Equal(t, tc.wantInspected, parsed.Body)
		})
	}
}

func TestWebBotAuthHookEnv(t *testing.T) {
	filter := `web_bot_auth.Status == "valid" && "chatgpt" in web_bot_auth.Names && web_bot_auth.Signatures[0].BodyBound`

	stages := []struct {
		name    string
		stage   hookStage
		wantErr bool
	}{
		{name: "on_load has no request", stage: hookOnLoad, wantErr: true},
		{name: "pre_eval", stage: hookPreEval},
		{name: "post_eval", stage: hookPostEval},
		{name: "on_match", stage: hookOnMatch},
		{name: "on_challenge", stage: hookOnChallenge},
		{name: "on_challenge_submit", stage: hookOnChallengeSubmit},
	}

	for _, tc := range stages {
		t.Run(tc.name, func(t *testing.T) {
			h := Hook{Filter: filter}

			err := h.Build(t.Context(), tc.stage, nil)
			if tc.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestWebBotAuthHookValue(t *testing.T) {
	valid := &webbotauth.Result{
		Status:     webbotauth.StatusValid,
		Names:      []string{"chatgpt"},
		Signatures: []webbotauth.SignatureResult{{Status: webbotauth.StatusValid, Name: "chatgpt"}},
	}

	tests := []struct {
		name   string
		result *webbotauth.Result
		filter string
		want   bool
	}{
		{name: "unverified request reads none", filter: `web_bot_auth.Status == "none"`, want: true},
		{name: "unverified request has no names", filter: `"chatgpt" in web_bot_auth.Names`, want: false},
		{name: "unverified request has no signatures", filter: `len(web_bot_auth.Signatures) == 0`, want: true},
		{name: "verified request", result: valid, filter: `web_bot_auth.Status == "valid" && "chatgpt" in web_bot_auth.Names`, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := Hook{Filter: tc.filter}
			require.NoError(t, h.Build(t.Context(), hookOnMatch, nil))

			state := &AppsecRequestState{HookVars: map[string]string{}, WebBotAuth: tc.result}
			env := GetOnMatchEnv(t.Context(), &AppsecRuntimeConfig{}, state, &ParsedRequest{}, pipeline.Event{})

			out, err := expr.Run(h.FilterExpr, env)
			require.NoError(t, err)
			require.Equal(t, tc.want, out)
		})
	}
}

func TestWebBotAuthConfigLoad(t *testing.T) {
	cfg := newTestConfig()

	require.NoError(t, cfg.LoadByPath(writeTempYAML(t, `
name: base
web_bot_auth:
  max_lifetime: 1h
`)))
	require.NoError(t, cfg.LoadByPath(writeTempYAML(t, `
name: bots
web_bot_auth:
  unavailable_body: ignore
`)))

	rt, err := cfg.Build(t.Context(), &cwhub.Hub{})
	require.NoError(t, err)
	require.Equal(t, time.Hour, rt.WebBotAuth.MaxLifetime, "set by the first config")
	require.Equal(t, webbotauth.UnavailableBodyIgnore, rt.WebBotAuth.UnavailableBody, "set by the second config")
	require.Equal(t, webbotauth.DefaultMaxSignatures, rt.WebBotAuth.MaxSignatures)

	bad := newTestConfig()
	require.NoError(t, bad.LoadByPath(writeTempYAML(t, `
name: bad
web_bot_auth:
  unavailable_body: drop
`)))

	_, err = bad.Build(t.Context(), &cwhub.Hub{})
	require.ErrorContains(t, err, "unavailable_body")
}
