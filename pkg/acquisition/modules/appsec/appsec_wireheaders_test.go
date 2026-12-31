package appsecacquisition

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/csa"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func TestAppsecWireHeaders(t *testing.T) {
	const (
		form = "application/x-www-form-urlencoded"
		text = "text/plain"
	)

	postArgs := `SecRule ARGS_POST:user "@streq evil" "id:1,phase:2,log,deny,msg:'post args'"`

	tests := []struct {
		name    string
		rule    string
		headers http.Header
		wire    []csa.Header
		blocked bool
	}{
		{
			name:    "host is not added twice",
			rule:    `SecRule &REQUEST_HEADERS:Host "@eq 1" "id:1,phase:1,log,deny,msg:'one host'"`,
			wire:    []csa.Header{{Name: "host", Value: "example.com"}},
			blocked: true,
		},
		{
			name:    "every client host is visible",
			rule:    `SecRule &REQUEST_HEADERS:Host "@eq 2" "id:1,phase:1,log,deny,msg:'two hosts'"`,
			wire:    []csa.Header{{Name: "Host", Value: "a"}, {Name: "Host", Value: "b"}},
			blocked: true,
		},
		{
			name:    "client transfer-encoding, not the bouncer's",
			rule:    `SecRule REQUEST_HEADERS:Transfer-Encoding "@streq xchunked" "id:1,phase:1,log,deny,msg:'te'"`,
			wire:    []csa.Header{{Name: "Transfer-Encoding", Value: "xchunked"}},
			blocked: true,
		},
		{
			name: "bouncer's transfer-encoding is not evaluated",
			rule: `SecRule REQUEST_HEADERS:Transfer-Encoding "@streq chunked" "id:1,phase:1,log,deny,msg:'te'"`,
			wire: []csa.Header{{Name: "Host", Value: "a"}},
		},
		{
			// An empty list is a client without headers, not a v1 request.
			name:    "no wire header",
			rule:    `SecRule REQUEST_HEADERS:X-Attack "@streq 1" "id:1,phase:1,log,deny,msg:'header'"`,
			headers: http.Header{"X-Attack": {"1"}},
			wire:    []csa.Header{},
		},
		{
			name:    "v1 request",
			rule:    `SecRule REQUEST_HEADERS:X-Attack "@streq 1" "id:1,phase:1,log,deny,msg:'header'"`,
			headers: http.Header{"X-Attack": {"1"}},
			blocked: true,
		},
		{
			// Coraza picks the body processor from the first Content-Type.
			name:    "order is kept, form first",
			rule:    postArgs,
			wire:    []csa.Header{{Name: "content-type", Value: form}, {Name: "Content-Type", Value: text}},
			blocked: true,
		},
		{
			name: "order is kept, form last",
			rule: postArgs,
			wire: []csa.Header{{Name: "content-type", Value: text}, {Name: "Content-Type", Value: form}},
		},
		{
			name:    "client port and server name",
			rule:    `SecRule REMOTE_PORT "@eq 51234" "id:1,phase:1,log,deny,msg:'port',chain"` + "\n" + `SecRule SERVER_NAME "@streq example.com" "t:none"`,
			wire:    []csa.Header{},
			blocked: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			testAppSecEngine(t, appsecRuleTest{
				name:                tc.name,
				expected_load_ok:    true,
				inband_native_rules: []string{tc.rule},
				input_request: appsec.ParsedRequest{
					ClientIP:         "1.2.3.4",
					ClientPort:       51234,
					RemoteAddr:       "127.0.0.1",
					Method:           "POST",
					URI:              "/",
					ClientHost:       "example.com",
					Headers:          tc.headers,
					WireHeaders:      tc.wire,
					TransferEncoding: []string{"chunked"},
					Body:             []byte("user=evil"),
					HTTPRequest:      &http.Request{Host: "example.com"},
				},
				output_asserts: func(_ []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
					require.Len(t, responses, 1)
					require.Equal(t, tc.blocked, responses[0].InBandInterrupt)
				},
			})
		})
	}
}
