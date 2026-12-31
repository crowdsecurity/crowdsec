package apiserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func setupBotAuthLAPI(t *testing.T) LAPI {
	t.Helper()

	ctx := t.Context()
	lapi := SetupLAPITest(t, ctx)

	future := time.Now().Unix() + 3600
	past := time.Now().Unix() - 3600

	err := lapi.DBClient.CreateBotAuthDirectory(ctx, database.BotAuthDirectoryInput{
		Name:   "bot",
		URL:    "https://bot.example/.well-known/http-message-signatures-directory",
		Labels: []string{"ai-agent"},
	}, &webbotauth.Directory{
		MaxAge:   time.Hour,
		Warnings: []string{"kid is not the thumbprint"},
		Keys: []*webbotauth.Key{
			{Thumbprint: "good", Raw: json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"AA"}`), Expires: &future},
			{Thumbprint: "expired", Raw: json.RawMessage(`{"kty":"OKP"}`), Expires: &past},
		},
	}, time.Now())
	require.NoError(t, err)

	return lapi
}

func TestBotAuthList(t *testing.T) {
	tests := []struct {
		name      string
		query     string
		wantKeys  []string
		wantState bool
	}{
		{"full", "", []string{"expired", "good"}, true},
		{"usable only", "?usable_only=true", []string{"good"}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lapi := setupBotAuthLAPI(t)

			w := lapi.RecordResponse(t, t.Context(), http.MethodGet, "/v1/botauth"+tc.query, emptyBody, passwordAuthType)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			var dirs models.BotAuthDirectories
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dirs))
			require.Len(t, dirs, 1)

			d := dirs[0]
			require.Equal(t, "bot", *d.Name)
			require.Equal(t, []string{"ai-agent"}, d.Labels)

			got := []string{}
			for _, k := range d.Keys {
				got = append(got, *k.Thumbprint)
			}

			require.Equal(t, tc.wantKeys, got)
			require.Equal(t, tc.wantState, d.LastFetchAt != nil)
			require.Equal(t, tc.wantState, d.Warnings != nil)
			require.Equal(t, tc.wantState, d.UpdatedAt != nil)

			// The WAF needs the key material itself.
			jwk, err := json.Marshal(d.Keys[len(d.Keys)-1].Jwk)
			require.NoError(t, err)
			require.JSONEq(t, `{"kty":"OKP","crv":"Ed25519","x":"AA"}`, string(jwk))
		})
	}
}

func TestBotAuthETag(t *testing.T) {
	for _, path := range []string{"/v1/botauth", "/v1/botauth?usable_only=true"} {
		t.Run(path, func(t *testing.T) {
			ctx := t.Context()
			lapi := setupBotAuthLAPI(t)

			get := func(ifNoneMatch string) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, http.NoBody)
				require.NoError(t, err)
				AddAuthHeaders(req, lapi.loginResp)

				if ifNoneMatch != "" {
					req.Header.Set("If-None-Match", ifNoneMatch)
				}

				req.RemoteAddr = "127.0.0.1:1234"
				lapi.router.ServeHTTP(w, req)

				return w
			}

			first := get("")
			require.Equal(t, http.StatusOK, first.Code)

			etag := first.Header().Get("ETag")
			require.NotEmpty(t, etag)

			second := get(etag)
			require.Equal(t, http.StatusNotModified, second.Code)
			require.Empty(t, second.Body.Bytes())

			require.Equal(t, http.StatusOK, get(`"stale"`).Code)

			dir, err := lapi.DBClient.GetBotAuthDirectory(ctx, "bot")
			require.NoError(t, err)

			// A data change must change the ETag.
			require.NoError(t, lapi.DBClient.SaveFetchResult(ctx, dir.ID, &webbotauth.Directory{
				Keys: []*webbotauth.Key{{Thumbprint: "rotated", Raw: json.RawMessage(`{}`)}},
			}, nil, time.Now()))

			third := get(etag)
			require.Equal(t, http.StatusOK, third.Code)
			require.NotEqual(t, etag, third.Header().Get("ETag"))
		})
	}
}

func TestBotAuthRequiresMachineAuth(t *testing.T) {
	lapi := setupBotAuthLAPI(t)

	w := lapi.RecordResponse(t, t.Context(), http.MethodGet, "/v1/botauth", emptyBody, apiKeyAuthType)
	require.Equal(t, http.StatusUnauthorized, w.Code, "bouncer key must be refused")
}
