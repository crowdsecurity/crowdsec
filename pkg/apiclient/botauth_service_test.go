package apiclient

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBotAuthList(t *testing.T) {
	const etag = `"abc"`

	mux, urlx, teardown := setup()
	defer teardown()

	mux.HandleFunc("/botauth", func(w http.ResponseWriter, r *http.Request) {
		testMethod(t, r, http.MethodGet)
		w.Header().Set("ETag", etag)

		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		if r.URL.Query().Get("usable_only") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		_, _ = w.Write([]byte(`[{"name":"bot","url":"https://bot.example/d","require_signed_directory":false,"keys":[{"thumbprint":"t","jwk":{"kty":"OKP"},"directory_signed":false,"supported":true}]}]`))
	})

	apiURL, err := url.Parse(urlx + "/")
	require.NoError(t, err)

	client, err := NewDefaultClient(apiURL, "v1", "test", nil)
	require.NoError(t, err)

	tests := []struct {
		name            string
		etag            string
		wantNotModified bool
		wantDirs        int
	}{
		{"first poll", "", false, 1},
		{"unchanged", etag, true, 0},
		{"stale etag", `"old"`, false, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := client.BotAuth.List(t.Context(), BotAuthListOpts{UsableOnly: true}, tc.etag)
			require.NoError(t, err)
			require.Equal(t, etag, got.ETag)
			require.Equal(t, tc.wantNotModified, got.NotModified)
			require.Len(t, got.Directories, tc.wantDirs)
		})
	}
}
