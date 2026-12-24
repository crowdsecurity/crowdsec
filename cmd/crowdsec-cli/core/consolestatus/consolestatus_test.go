package consolestatus

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database"
)

func TestPAPIPermissions(t *testing.T) {
	db, err := database.NewClient(t.Context(), &csconfig.DatabaseCfg{
		Type: "sqlite", DbPath: filepath.Join(t.TempDir(), "test.sqlite"),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Ent.Close()) })

	token, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	require.NoError(t, db.SaveAPICToken(t.Context(), token))

	for _, tc := range []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"plan restriction", 402, `{"error":"Polling requires a premium plan"}`, "Polling requires a premium plan (402)"},
		{"missing message", 402, `{}`, "unable to get PAPI permissions: unable to query PAPI :  (402)"},
		{"empty message", 402, `{"error":""}`, "unable to get PAPI permissions: unable to query PAPI :  (402)"},
		{"empty body", 402, "", "unable to get PAPI permissions: failed to decode response: EOF"},
		{"invalid request", 400, `{"error":"Bad request"}`, "unable to get PAPI permissions: unable to query PAPI : Bad request (400)"},
		{"success", 200, `{"status":"ok","plan":"premium","categories":["alerts","decisions"]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()

			cfg := &csconfig.LocalApiServerCfg{
				OnlineClient: &csconfig.OnlineApiClientCfg{
					Credentials: &csconfig.ApiCredentialsCfg{URL: server.URL + "/", PapiURL: server.URL + "/"},
					Sharing:     new(false),
					PullConfig:  csconfig.CapiPullConfig{Community: new(false), Blocklists: new(false)},
				},
			}

			info, err := QueryPAPIInfo(t.Context(), cfg, db)
			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, PAPIInfo{
				Plan:       "premium",
				Categories: []string{"alerts", "decisions"},
				LastOrder:  "never",
			}, info)
		})
	}
}
