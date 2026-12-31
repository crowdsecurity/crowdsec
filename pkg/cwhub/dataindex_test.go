package cwhub

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/downloader"
)

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func discardLogger() *logrus.Logger {
	l := logrus.New()
	l.Out = io.Discard

	return l
}

// fakeHub serves fixed bodies by path, with optional headers, and records the requests.
type fakeHub struct {
	mu       sync.Mutex
	files    map[string]string
	headers  map[string]http.Header
	requests []*http.Request
}

func (f *fakeHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	body, ok := f.files[r.URL.Path]
	hdr := f.headers[r.URL.Path]
	f.mu.Unlock()

	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	maps.Copy(w.Header(), hdr)

	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == w.Header().Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	_, _ = io.WriteString(w, body)
}

func (f *fakeHub) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	ret := make([]string, 0, len(f.requests))
	for _, r := range f.requests {
		ret = append(ret, r.Method+" "+r.URL.Path)
	}

	return ret
}

func TestDataBranch(t *testing.T) {
	tests := []struct {
		version string
		want    string
	}{
		{"", "master"},
		{"dev", "master"},
		{"v1.7.0", "master"},
		{"v1.8.3", "master"},
		{"v1.8.4", "v1.8.4"},
		{"v1.8.4-rc1", "v1.8.4"},
		{"v1.9.0", "v1.9.0"},
		{"v2.0.1+build", "v2.0.1"},
	}

	for _, tc := range tests {
		t.Run(tc.version, func(t *testing.T) {
			require.Equal(t, tc.want, DataBranch(tc.version))
		})
	}
}

func TestDataIndexClassify(t *testing.T) {
	idx := &DataIndex{Format: 1, Files: map[string]DataIndexEntry{
		"web/a.txt": {Latest: sha("v2"), Versions: map[string]DataIndexVersion{sha("v1"): {}, sha("v2"): {}}},
	}}

	tests := []struct {
		name  string
		path  string
		local string
		want  DataFileStatus
	}{
		{"latest", "web/a.txt", sha("v2"), DataFileUpToDate},
		{"older version", "web/a.txt", sha("v1"), DataFileOutdated},
		{"edited", "web/a.txt", sha("mine"), DataFileCustom},
		{"no local copy", "web/a.txt", "", DataFileMissing},
		{"not in index", "web/b.txt", sha("v1"), DataFileUnknown},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, idx.Classify(tc.path, tc.local))
		})
	}

	var none *DataIndex
	require.Equal(t, DataFileUnknown, none.Classify("web/a.txt", sha("v2")))
}

func TestDataPath(t *testing.T) {
	d := &Downloader{}

	path, ok := d.DataPath("https://hub-data.crowdsec.net/web/backdoors.txt")
	require.True(t, ok)
	require.Equal(t, "web/backdoors.txt", path)

	_, ok = d.DataPath("https://example.com/web/backdoors.txt")
	require.False(t, ok)

	_, ok = d.DataPath("https://hub-data.crowdsec.net.evil.com/web/backdoors.txt")
	require.False(t, ok)

	d.DataURL = "https://hub-data-dev.crowdsec.net"
	path, ok = d.DataPath("https://hub-data-dev.crowdsec.net/web/backdoors.txt")
	require.True(t, ok)
	require.Equal(t, "web/backdoors.txt", path)

	// items keep pointing to the public host
	path, ok = d.DataPath("https://hub-data.crowdsec.net/web/backdoors.txt")
	require.True(t, ok)
	require.Equal(t, "web/backdoors.txt", path)
}

func TestFetchDataFile(t *testing.T) {
	md5sum := md5.Sum([]byte("branch content"))

	tests := []struct {
		name      string
		branch    string
		files     map[string]string
		headers   map[string]http.Header
		wantHash  string
		wantBody  string
		wantReqs  []string
		wantError any
	}{
		{
			name:     "from the branch",
			branch:   "v1.8.4",
			files:    map[string]string{"/v1.8.4/web/a.txt": "branch content", "/web/a.txt": "master content"},
			wantHash: sha("branch content"),
			wantBody: "branch content",
			wantReqs: []string{"GET /v1.8.4/web/a.txt"},
		},
		{
			name:     "404 on the branch falls back to master",
			branch:   "v1.8.4",
			files:    map[string]string{"/web/a.txt": "master content"},
			wantHash: sha("master content"),
			wantBody: "master content",
			wantReqs: []string{"GET /v1.8.4/web/a.txt", "GET /web/a.txt"},
		},
		{
			name:     "master reads the root only",
			branch:   "master",
			files:    map[string]string{"/master/web/a.txt": "wrong", "/web/a.txt": "master content"},
			wantHash: sha("master content"),
			wantBody: "master content",
			wantReqs: []string{"GET /web/a.txt"},
		},
		{
			name:     "an MD5 etag is not a digest",
			branch:   "v1.8.4",
			files:    map[string]string{"/v1.8.4/web/a.txt": "branch content"},
			headers:  map[string]http.Header{"/v1.8.4/web/a.txt": {"Etag": {`"` + hex.EncodeToString(md5sum[:]) + `"`}}},
			wantHash: sha("branch content"),
			wantBody: "branch content",
			wantReqs: []string{"GET /v1.8.4/web/a.txt"},
		},
		{
			name:      "sha256 mismatch writes nothing",
			branch:    "v1.8.4",
			files:     map[string]string{"/v1.8.4/web/a.txt": "tampered"},
			wantHash:  sha("branch content"),
			wantReqs:  []string{"GET /v1.8.4/web/a.txt"},
			wantError: &downloader.HashMismatchError{},
		},
		{
			name:      "missing everywhere",
			branch:    "v1.8.4",
			wantHash:  sha("x"),
			wantReqs:  []string{"GET /v1.8.4/web/a.txt", "GET /web/a.txt"},
			wantError: &NotFoundError{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hub := &fakeHub{files: tc.files, headers: tc.headers}
			srv := httptest.NewServer(hub)
			t.Cleanup(srv.Close)

			d := &Downloader{DataURL: srv.URL, DataBranch: tc.branch}
			dest := filepath.Join(t.TempDir(), "sub", "a.txt")

			err := d.FetchDataFile(t.Context(), "web/a.txt", dest, tc.wantHash, discardLogger())
			require.Equal(t, tc.wantReqs, hub.paths())

			if tc.wantError != nil {
				require.ErrorAs(t, err, tc.wantError)
				require.NoFileExists(t, dest)

				return
			}

			require.NoError(t, err)

			got, err := os.ReadFile(dest)
			require.NoError(t, err)
			require.Equal(t, tc.wantBody, string(got))
		})
	}
}

func TestFetchDataIndex(t *testing.T) {
	index := `{"format":1,"files":{"web/a.txt":{"latest":"` + sha("a") + `","versions":{"` + sha("a") + `":{"size":1}}}}}`
	md5sum := md5.Sum([]byte(index))

	tests := []struct {
		name        string
		body        string
		headers     http.Header
		wantErr     string
		wantErrType any
	}{
		{name: "sha256 etag", body: index, headers: http.Header{"Etag": {sha(index)}}},
		{name: "md5 etag is ignored", body: index, headers: http.Header{"Etag": {`"` + hex.EncodeToString(md5sum[:]) + `"`}}},
		{name: "sha256 etag mismatch", body: index, headers: http.Header{"Etag": {sha("other")}}, wantErrType: &downloader.HashMismatchError{}},
		{name: "unknown format", body: `{"format":2,"files":{}}`, wantErr: "unsupported data index format 2"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hub := &fakeHub{
				files:   map[string]string{"/v1.8.4/.data-index.json": tc.body},
				headers: map[string]http.Header{"/v1.8.4/.data-index.json": tc.headers},
			}
			srv := httptest.NewServer(hub)
			t.Cleanup(srv.Close)

			d := &Downloader{
				// the hub index branch must not leak into the data index URL
				Branch:        "v1.8.0",
				URLTemplate:   srv.URL + "/%s/%s",
				DataBranch:    "v1.8.4",
				DataIndexFile: filepath.Join(t.TempDir(), DataIndexFileName),
			}

			updated, err := d.FetchDataIndex(t.Context(), true, discardLogger())

			switch {
			case tc.wantErrType != nil:
				require.ErrorAs(t, err, tc.wantErrType)
			case tc.wantErr != "":
				require.ErrorContains(t, err, tc.wantErr)
			default:
				require.NoError(t, err)
				require.True(t, updated)

				idx, err := d.DataIndex(t.Context(), discardLogger())
				require.NoError(t, err)
				require.Equal(t, sha("a"), idx.Files["web/a.txt"].Latest)

				return
			}

			require.False(t, updated)
			require.NoFileExists(t, d.DataIndexFile)
		})
	}
}

func TestFetchDataIndexRevalidation(t *testing.T) {
	index := `{"format":1,"files":{}}`
	hub := &fakeHub{
		files:   map[string]string{"/master/.data-index.json": index},
		headers: map[string]http.Header{"/master/.data-index.json": {"Etag": {sha(index)}}},
	}
	srv := httptest.NewServer(hub)
	t.Cleanup(srv.Close)

	newDownloader := func(file string) *Downloader {
		return &Downloader{URLTemplate: srv.URL + "/%s/%s", DataIndexFile: file}
	}

	file := filepath.Join(t.TempDir(), DataIndexFileName)
	ctx := t.Context()

	updated, err := newDownloader(file).FetchDataIndex(ctx, false, discardLogger())
	require.NoError(t, err)
	require.True(t, updated)
	require.Len(t, hub.requests, 1)
	require.Empty(t, hub.requests[0].Header.Get("If-None-Match"))

	// fresh (24h default): no request
	_, err = newDownloader(file).DataIndex(ctx, discardLogger())
	require.NoError(t, err)
	require.Len(t, hub.requests, 1)

	// forced: conditional request, the hub answers 304
	updated, err = newDownloader(file).FetchDataIndex(ctx, true, discardLogger())
	require.NoError(t, err)
	require.False(t, updated)
	require.Len(t, hub.requests, 2)
	require.Equal(t, sha(index), hub.requests[1].Header.Get("If-None-Match"))

	// max-age=0 from the hub: the next lookup revalidates
	hub.headers["/master/.data-index.json"]["Cache-Control"] = []string{"public, max-age=0"}

	_, err = newDownloader(file).FetchDataIndex(ctx, true, discardLogger())
	require.NoError(t, err)
	require.Len(t, hub.requests, 3)

	_, err = newDownloader(file).DataIndex(ctx, discardLogger())
	require.NoError(t, err)
	require.Len(t, hub.requests, 4)
}

func TestDataIndexGoneFromHub(t *testing.T) {
	hub := &fakeHub{files: map[string]string{}}
	srv := httptest.NewServer(hub)
	t.Cleanup(srv.Close)

	// a copy left by another branch or URL, due for revalidation
	file := filepath.Join(t.TempDir(), DataIndexFileName)
	require.NoError(t, os.WriteFile(file, []byte(`{"format":1,"files":{"web/a.txt":{"latest":"`+sha("a")+`"}}}`), 0o644))
	require.NoError(t, os.WriteFile(file+".meta", []byte(`{"fetched_at":"2020-01-01T00:00:00Z","max_age":1}`), 0o644))

	d := &Downloader{URLTemplate: srv.URL + "/%s/%s", DataIndexFile: file}

	idx, err := d.DataIndex(t.Context(), discardLogger())
	require.Error(t, err)
	require.Nil(t, idx)
	require.Equal(t, []string{"GET /master/.data-index.json"}, hub.paths())
	require.NoFileExists(t, file)
	require.NoFileExists(t, file+".meta")
}
