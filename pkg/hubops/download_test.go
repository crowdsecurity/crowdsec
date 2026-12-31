package hubops

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/cwhub"
)

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func indexFor(latest string, older ...string) string {
	versions := `"` + sha(latest) + `":{"size":1}`
	for _, o := range older {
		versions += `,"` + sha(o) + `":{"size":1}`
	}

	return `{"format":1,"files":{"web/a.txt":{"latest":"` + sha(latest) + `","versions":{` + versions + `}}}}`
}

type fakeHub struct {
	mu    sync.Mutex
	files map[string]string
	reqs  []string
}

func (f *fakeHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reqs = append(f.reqs, r.URL.Path)

	body, ok := f.files[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	_, _ = io.WriteString(w, body)
}

func TestDownloadIndexedData(t *testing.T) {
	tests := []struct {
		name string
		// index the client holds, and the one the hub serves on revalidation
		localIndex  string
		remoteIndex string
		remoteFile  string
		local       string // "" = no local file
		sourceURL   string
		force       bool

		wantHandled    bool
		wantDownloaded bool
		wantContent    string
		wantReqs       []string
		wantErr        string
	}{
		{
			name: "up to date: no request", localIndex: indexFor("v2", "v1"), local: "v2",
			wantHandled: true, wantContent: "v2", wantReqs: nil,
		},
		{
			name: "outdated: downloaded", localIndex: indexFor("v2", "v1"), remoteFile: "v2", local: "v1",
			wantHandled: true, wantDownloaded: true, wantContent: "v2", wantReqs: []string{"/v1.8.4/web/a.txt"},
		},
		{
			name: "missing: downloaded", localIndex: indexFor("v2"), remoteFile: "v2",
			wantHandled: true, wantDownloaded: true, wantContent: "v2", wantReqs: []string{"/v1.8.4/web/a.txt"},
		},
		{
			name: "custom: kept", localIndex: indexFor("v2", "v1"), remoteFile: "v2", local: "mine",
			wantHandled: true, wantContent: "mine", wantReqs: nil,
		},
		{
			name: "custom with force: overwritten", localIndex: indexFor("v2", "v1"), remoteFile: "v2", local: "mine", force: true,
			wantHandled: true, wantDownloaded: true, wantContent: "v2", wantReqs: []string{"/v1.8.4/web/a.txt"},
		},
		{
			name: "not in the index: left to the caller", localIndex: `{"format":1,"files":{}}`, local: "mine",
			wantContent: "mine",
		},
		{
			name: "other host: left to the caller", localIndex: indexFor("v2"), local: "v1",
			sourceURL: "https://example.com/web/a.txt", wantContent: "v1",
		},
		{
			name: "stale index: revalidated, then retried", localIndex: indexFor("v2", "v1"), remoteIndex: indexFor("v3", "v2", "v1"),
			remoteFile: "v3", local: "v1",
			wantHandled: true, wantDownloaded: true, wantContent: "v3",
			wantReqs: []string{"/v1.8.4/web/a.txt", "/v1.8.4/.data-index.json", "/v1.8.4/web/a.txt"},
		},
		{
			name: "sha256 mismatch after revalidation: error, file kept", localIndex: indexFor("v2", "v1"), remoteIndex: indexFor("v2", "v1"),
			remoteFile: "tampered", local: "v1",
			wantHandled: true, wantContent: "v1", wantErr: "hash mismatch",
			wantReqs: []string{"/v1.8.4/web/a.txt", "/v1.8.4/.data-index.json", "/v1.8.4/web/a.txt"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hub := &fakeHub{files: map[string]string{}}
			if tc.remoteFile != "" {
				hub.files["/v1.8.4/web/a.txt"] = tc.remoteFile
			}

			if tc.remoteIndex != "" {
				hub.files["/v1.8.4/.data-index.json"] = tc.remoteIndex
			}

			srv := httptest.NewServer(hub)
			t.Cleanup(srv.Close)

			dir := t.TempDir()
			indexFile := filepath.Join(dir, cwhub.DataIndexFileName)
			require.NoError(t, os.WriteFile(indexFile, []byte(tc.localIndex), 0o644))
			// a fresh copy, so only a hash mismatch makes the client revalidate
			require.NoError(t, os.WriteFile(indexFile+".meta", []byte(`{"fetched_at":"2999-01-01T00:00:00Z","max_age":86400000000000}`), 0o644))

			dest := filepath.Join(dir, "a.txt")
			if tc.local != "" {
				require.NoError(t, os.WriteFile(dest, []byte(tc.local), 0o644))
			}

			dp := &cwhub.Downloader{
				URLTemplate:   srv.URL + "/%s/%s",
				DataURL:       srv.URL,
				DataBranch:    "v1.8.4",
				DataIndexFile: indexFile,
			}

			sourceURL := tc.sourceURL
			if sourceURL == "" {
				sourceURL = srv.URL + "/web/a.txt"
			}

			handled, downloaded, err := downloadIndexedData(t.Context(), dp, sourceURL, dest, tc.force)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			require.Equal(t, tc.wantHandled, handled)
			require.Equal(t, tc.wantDownloaded, downloaded)
			require.Equal(t, tc.wantReqs, hub.reqs)

			got, err := os.ReadFile(dest)
			require.NoError(t, err)
			require.Equal(t, tc.wantContent, string(got))
		})
	}
}

func TestDownloadIndexedDataWithoutProvider(t *testing.T) {
	handled, downloaded, err := downloadIndexedData(t.Context(), nil, "https://hub-data.crowdsec.net/web/a.txt", "/nonexistent", false)
	require.NoError(t, err)
	require.False(t, handled)
	require.False(t, downloaded)
}
