package appsec

import (
	"bufio"
	"net/http"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/csa"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/ja4h"
)

const testBouncerAddr = "10.0.0.1:4242"

// parseV1 parses what a v1 bouncer sends for env: the client's headers plus the metadata ones,
// parsed by net/http.
func parseV1(t *testing.T, env *csa.Envelope, version string, settings BodySettings) ParsedRequest {
	t.Helper()

	var raw strings.Builder

	raw.WriteString("POST / HTTP/1.1\r\nHost: engine\r\n")

	chunked := false

	for _, h := range env.Headers {
		if strings.EqualFold(h.Name, "Host") {
			continue
		}

		chunked = chunked || strings.EqualFold(h.Name, "Transfer-Encoding")

		raw.WriteString(h.Name + ": " + h.Value + "\r\n")

		if strings.EqualFold(h.Name, "User-Agent") {
			raw.WriteString(UserAgentHeaderName + ": " + h.Value + "\r\n")
		}
	}

	for name, value := range map[string]string{
		IPHeaderName:            env.Meta.ClientIP,
		URIHeaderName:           env.Meta.Target,
		VerbHeaderName:          env.Meta.Method,
		HostHeaderName:          env.Meta.Authority,
		APIKeyHeaderName:        "key",
		HTTPVersionHeaderName:   version,
		TransactionIDHeaderName: env.Meta.TransactionID,
	} {
		raw.WriteString(name + ": " + value + "\r\n")
	}

	raw.WriteString("\r\n")

	if chunked {
		raw.WriteString("d\r\n" + string(env.Body) + "\r\n0\r\n\r\n")
	} else {
		raw.Write(env.Body)
	}

	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw.String())))
	require.NoError(t, err)

	r.RemoteAddr = testBouncerAddr

	parsed, err := NewParsedRequestFromRequest(r, log.NewEntry(log.New()), settings)
	require.NoError(t, err)

	return parsed
}

// Hooks, events and JA4H must not change when a bouncer moves to v2.
func TestEnvelopeMatchesV1(t *testing.T) {
	form := csa.Header{Name: "content-type", Value: "application/x-www-form-urlencoded"}
	bodyLength := csa.Header{Name: "content-length", Value: "13"}

	tests := []struct {
		name     string
		target   string
		protocol string
		version  string
		headers  []csa.Header
		body     string
	}{
		{
			name:     "browser request",
			target:   "/a?b=c&b=d",
			protocol: "HTTP/1.1",
			version:  "11",
			headers: []csa.Header{
				{Name: "Host", Value: "example.com"},
				{Name: "user-agent", Value: "curl/8"},
				{Name: "accept-language", Value: "fr-FR,en"},
				{Name: "COOKIE", Value: "b=1; a=2"},
				{Name: "Referer", Value: "https://example.com/"},
				{Name: "X-Dup", Value: "1"},
				{Name: "x-dup", Value: "2"},
			},
		},
		{
			name:     "body",
			target:   "/login",
			protocol: "HTTP/1.1",
			version:  "11",
			headers:  []csa.Header{{Name: "Host", Value: "example.com"}, form, bodyLength},
			body:     "user=a&pass=b",
		},
		{
			name:     "chunked body with a content length",
			target:   "/login",
			protocol: "HTTP/1.1",
			version:  "11",
			headers:  []csa.Header{form, bodyLength, {Name: "transfer-encoding", Value: "chunked"}},
			body:     "user=a&pass=b",
		},
		{
			name:     "http/2",
			target:   "/",
			protocol: "HTTP/2.0",
			version:  "20",
			headers:  []csa.Header{{Name: "accept", Value: "*/*"}},
		},
		{
			name:     "empty user agent",
			target:   "/",
			protocol: "HTTP/1.0",
			version:  "10",
			headers:  []csa.Header{{Name: "User-Agent"}, {Name: "Accept", Value: "*/*"}},
		},
		{
			name:     "malformed target",
			target:   "/%zz?x=%zz",
			protocol: "HTTP/1.1",
			version:  "11",
			headers:  []csa.Header{},
		},
		{
			name:     "target with a scheme",
			target:   "http://other/path?a=1",
			protocol: "HTTP/1.1",
			version:  "11",
			headers:  []csa.Header{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := &csa.Envelope{
				Meta: csa.Meta{
					Method: "POST", Target: tc.target, Protocol: tc.protocol, ClientIP: "192.0.2.10",
					ClientPort: 51234, Authority: "example.com", TransactionID: "tx",
				},
				Headers:  tc.headers,
				Body:     []byte(tc.body),
				BodySize: uint64(len(tc.body)),
			}

			v1 := parseV1(t, env, tc.version, BodySettings{})
			v2 := NewParsedRequestFromEnvelope(t.Context(), env, testBouncerAddr, BodySettings{}, log.NewEntry(log.New()))

			r1, r2 := v1.HTTPRequest, v2.HTTPRequest
			require.Equal(t, r1.Header, r2.Header)
			require.Equal(t, r1.URL, r2.URL)
			require.Equal(t, r1.TransferEncoding, r2.TransferEncoding)
			require.Equal(t, r1.ContentLength, r2.ContentLength)
			require.Equal(t,
				[]any{r1.Method, r1.Proto, r1.ProtoMajor, r1.ProtoMinor, r1.Host, r1.RemoteAddr, r1.RequestURI},
				[]any{r2.Method, r2.Proto, r2.ProtoMajor, r2.ProtoMinor, r2.Host, r2.RemoteAddr, r2.RequestURI})
			require.Equal(t, ja4h.JA4H(r1), ja4h.JA4H(r2))

			// These are only in v2, or can't be compared.
			v2.WireHeaders, v2.ClientPort = nil, 0
			v1.HTTPRequest, v2.HTTPRequest = nil, nil
			v1.ResponseChannel, v2.ResponseChannel = nil, nil
			require.Equal(t, tc.body, string(v2.Body))
			v1.Body, v2.Body = nil, nil
			require.Equal(t, v1, v2)
		})
	}
}

func TestEnvelopeWireHeaders(t *testing.T) {
	added := csa.Header{Name: "Host", Value: "example.com"}

	tests := []struct {
		name      string
		authority string
		headers   []csa.Header
		expected  []csa.Header
	}{
		{
			name:      "http/2 authority becomes a host header",
			authority: "example.com",
			headers:   []csa.Header{{Name: "accept", Value: "*/*"}},
			expected:  []csa.Header{{Name: "accept", Value: "*/*"}, added},
		},
		{
			name:      "client hosts are left alone",
			authority: "example.com",
			headers:   []csa.Header{{Name: "hOST", Value: "a"}, {Name: "Transfer-Encoding", Value: "x"}, {Name: "Host", Value: "b"}},
			expected:  []csa.Header{{Name: "hOST", Value: "a"}, {Name: "Transfer-Encoding", Value: "x"}, {Name: "Host", Value: "b"}},
		},
		{
			// nil would make the WAF evaluate the v1 headers.
			name:     "no header at all",
			expected: []csa.Header{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := &csa.Envelope{Meta: csa.Meta{Authority: tc.authority, Target: "/"}, Headers: tc.headers}

			parsed := NewParsedRequestFromEnvelope(t.Context(), env, testBouncerAddr, BodySettings{}, log.NewEntry(log.New()))
			require.Equal(t, tc.expected, parsed.WireHeaders)
			require.NotEmpty(t, parsed.UUID)
		})
	}
}

func TestEnvelopeOversizedBody(t *testing.T) {
	tests := []struct {
		name      string
		action    string
		size      uint64
		truncated bool
		body      string
		exceeded  bool
		partial   bool
	}{
		{name: "at the limit", action: BodySizeActionDrop, size: 4, body: "abcd"},
		{name: "complete, over the limit, drop", action: BodySizeActionDrop, size: 9, exceeded: true},
		{name: "complete, over the limit, partial", action: BodySizeActionPartial, size: 9, body: "abcd", partial: true},
		{name: "complete, over the limit, allow", action: BodySizeActionAllow, size: 9},
		// The bouncer sent exactly the limit, so the size received doesn't tell.
		{name: "truncated, drop", action: BodySizeActionDrop, size: 4, truncated: true, exceeded: true},
		{name: "truncated, partial", action: BodySizeActionPartial, size: 4, truncated: true, body: "abcd", partial: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := &csa.Envelope{Meta: csa.Meta{Target: "/"}, Body: []byte("abcd"), BodySize: tc.size, Truncated: tc.truncated}

			parsed := NewParsedRequestFromEnvelope(t.Context(), env, testBouncerAddr, BodySettings{MaxSize: 4, Action: tc.action}, log.NewEntry(log.New()))
			require.Equal(t, tc.body, string(parsed.Body))
			require.Equal(t, tc.exceeded, parsed.BodySizeExceeded)
			require.Equal(t, tc.partial, parsed.BodyTruncated)
		})
	}
}
