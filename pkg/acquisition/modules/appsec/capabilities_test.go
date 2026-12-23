package appsecacquisition

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/version"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
)

// fetch returns the status, headers and body of the response.
func (e *csaTestEngine) fetch(t *testing.T, method, path, key string, body []byte) (int, http.Header, string) {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), method, "http://"+e.tcp+path, bytes.NewReader(body))
	require.NoError(t, err)
	r.Header.Set(appsec.APIKeyHeaderName, key)
	r.Header.Set(appsec.IPHeaderName, "192.0.2.1")
	r.Header.Set(appsec.URIHeaderName, "/")
	r.Header.Set(appsec.VerbHeaderName, http.MethodGet)

	resp, err := http.DefaultClient.Do(r)
	require.NoError(t, err)

	defer resp.Body.Close()

	content, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, resp.Header, string(content)
}

func TestCapabilitiesDocument(t *testing.T) {
	const document = `{
  "request_formats": ["csa/1", "http/1"],
  "response_formats": ["json/1"],
  "limits": {
    "max_body_size": %d,
    "body_size_exceeded_action": %q,
    "max_header_count": 512,
    "max_header_bytes": 1048576,
    "max_body_frame": 1048576,
    "read_timeout_ms": 300,
    "max_read_time_ms": 30000
  },
  "ttl": 300,
  "engine": {"name": %q, "version": %q}
}`

	tests := []struct {
		name         string
		path         string
		endpoint     string
		appsecConfig string
		maxBodySize  int
		action       string
	}{
		{name: "defaults", path: "/", endpoint: "/_capabilities", maxBodySize: 10485760, action: "drop"},
		{
			name:     "changed by on_load",
			path:     "/appsec/",
			endpoint: "/appsec/_capabilities",
			appsecConfig: `
on_load:
  - apply: [SetMaxBodySize(1000), SetBodySizeExceededAction("partial")]
`,
			maxBodySize: 1000,
			action:      "partial",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			engine := newCSATestEngine(t, tc.path, tc.appsecConfig)

			status, header, body := engine.fetch(t, http.MethodGet, tc.endpoint, csaTestKey, nil)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, "application/vnd.crowdsec.appsec.capabilities+json", header.Get("Content-Type"))
			require.JSONEq(t, fmt.Sprintf(document, tc.maxBodySize, tc.action, t.Name(), version.String()), body)

			status, _, body = engine.fetch(t, http.MethodGet, tc.endpoint, "wrong", nil)
			require.Equal(t, http.StatusUnauthorized, status)
			require.Empty(t, body)

			status, _, _ = engine.fetch(t, http.MethodPost, tc.endpoint, csaTestKey, nil)
			require.Equal(t, http.StatusMethodNotAllowed, status)
		})
	}
}

func TestCapabilitiesETag(t *testing.T) {
	etags := map[string]string{}

	// The engines are named after the subtests.
	for name, config := range map[string]string{
		"a":     "",
		"b":     "",
		"other": "on_load:\n  - apply: [SetMaxBodySize(1000)]\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, header, _ := newCSATestEngine(t, "/", config).fetch(t, http.MethodGet, "/_capabilities", csaTestKey, nil)
			etags[name] = header.Get("ETag")
			require.Regexp(t, `^"[0-9a-f]+"$`, etags[name])
		})
	}

	require.Equal(t, etags["a"], etags["b"])
	require.NotEqual(t, etags["a"], etags["other"])
}

func TestCapabilitiesInResponses(t *testing.T) {
	engine := newCSATestEngine(t, "/", "")

	_, probe, document := engine.fetch(t, http.MethodGet, "/_capabilities", csaTestKey, nil)
	etag := probe.Get("ETag")

	tests := []struct {
		name   string
		path   string
		body   []byte
		status int
	}{
		{name: "v1", path: "/", status: http.StatusOK},
		{name: "v2", path: "/_csa", body: csaTestRequest{target: "/", ip: "192.0.2.1"}.envelope(), status: http.StatusOK},
		{name: "v2 blocked", path: "/_csa", body: csaTestRequest{target: "/?a=evil", ip: "192.0.2.1"}.envelope(), status: http.StatusForbidden},
		{name: "v2 malformed", path: "/_csa", body: []byte("nope"), status: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, header, _ := engine.fetch(t, http.MethodPost, tc.path, csaTestKey, tc.body)
			require.Equal(t, tc.status, status)
			require.Equal(t, etag, header.Get("X-Crowdsec-Appsec-Capabilities"))
		})
	}

	t.Run("unsupported version", func(t *testing.T) {
		status, header, body := engine.fetch(t, http.MethodPost, "/_csa", csaTestKey, []byte("CSA\x02"))
		require.Equal(t, http.StatusUnsupportedMediaType, status)
		require.Equal(t, probe.Get("Content-Type"), header.Get("Content-Type"))
		require.Equal(t, document, body)
	})
}
