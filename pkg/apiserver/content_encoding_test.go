package apiserver

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func gzipLayers(t *testing.T, data []byte, layers int) []byte {
	t.Helper()

	for range layers {
		var buf bytes.Buffer

		gz := gzip.NewWriter(&buf)
		_, err := gz.Write(data)
		require.NoError(t, err)
		require.NoError(t, gz.Close())

		data = buf.Bytes()
	}

	return data
}

func TestContentEncodingLimit(t *testing.T) {
	ctx := t.Context()
	router, _ := NewAPITest(t, ctx)

	login := []byte(`{"machine_id":"nope","password":"nope"}`)

	tests := []struct {
		name     string
		encoding string
		layers   int
		wantCode int
	}{
		{name: "one layer", encoding: "gzip", layers: 1, wantCode: http.StatusUnauthorized},
		{name: "three layers", encoding: "gzip, gzip, gzip", layers: 3, wantCode: http.StatusUnauthorized},
		{name: "empty items are not counted", encoding: "gzip,,, ,gzip", layers: 2, wantCode: http.StatusUnauthorized},
		{name: "four layers", encoding: "gzip, gzip, gzip, gzip", layers: 4, wantCode: http.StatusUnsupportedMediaType},
		{name: "many codings, single layer body", encoding: "gzip" + string(bytes.Repeat([]byte(",gzip"), 1000)), layers: 1, wantCode: http.StatusUnsupportedMediaType},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers/login", bytes.NewReader(gzipLayers(t, login, tc.layers)))
			require.NoError(t, err)
			req.Header.Set("User-Agent", UserAgent)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", tc.encoding)
			router.ServeHTTP(w, req)

			require.Equal(t, tc.wantCode, w.Code, w.Body.String())
		})
	}
}
