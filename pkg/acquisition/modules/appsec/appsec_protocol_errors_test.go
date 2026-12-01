package appsecacquisition

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func malformedURIRequest() appsec.ParsedRequest {
	return appsec.ParsedRequest{
		ClientIP:       "1.2.3.4",
		RemoteAddr:     "127.0.0.1",
		Method:         "GET",
		URI:            "/%zz?foo=MALICIOUS",
		Args:           url.Values{"foo": []string{"MALICIOUS"}},
		HTTPRequest:    &http.Request{Host: "example.com"},
		ProtocolErrors: []appsec.ProtocolError{{Kind: appsec.ProtocolErrorMalformedURI, Detail: `invalid URL escape "%zz"`}},
	}
}

var argsRule = []appsec_rule.CustomRule{
	{
		Name:      "rule1",
		Zones:     []string{"ARGS"},
		Variables: []string{"foo"},
		Match:     appsec_rule.Match{Type: "contains", Value: "MALICIOUS"},
	},
}

func requireDropped(t *testing.T, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
	t.Helper()

	require.Len(t, responses, 1)
	require.True(t, responses[0].InBandInterrupt)
	require.Equal(t, appsec.BanRemediation, responses[0].Action)
	require.Len(t, events, 3)
	require.Equal(t, pipeline.APPSEC, events[0].Type)
	require.True(t, events[1].Appsec.HasInBandMatches)
	require.True(t, events[2].Appsec.HasOutBandMatches)
	require.Equal(t, "protocol error: malformed_uri", events[1].Parsed["appsec_drop_reason"])
	require.Equal(t, "protocol error: malformed_uri", events[2].Parsed["appsec_drop_reason"])
}

func TestAppsecProtocolErrors(t *testing.T) {
	tests := []appsecRuleTest{
		{
			name:             "dropped by default in both bands, before rules run",
			expected_load_ok: true,
			inband_rules:     argsRule,
			input_request:    malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, statusCode int) {
				requireDropped(t, events, responses)
				require.Equal(t, http.StatusForbidden, statusCode)
				// Only the synthetic drop "rule", rule1 never ran.
				require.Len(t, events[1].Appsec.MatchedRules, 1)
				require.Equal(t, "protocol error: malformed_uri", events[1].Appsec.MatchedRules[0]["name"])
			},
		},
		{
			name:             "allowed kind goes through WAF evaluation",
			expected_load_ok: true,
			inband_rules:     argsRule,
			pre_eval: []appsec.Hook{
				{Filter: "ProtocolErrorMalformedURI in ProtocolErrors", Apply: []string{"AllowProtocolError(ProtocolErrorMalformedURI)"}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.True(t, responses[0].InBandInterrupt)
				require.Len(t, events, 2)
				require.Equal(t, pipeline.LOG, events[1].Type)
				require.Empty(t, events[1].Parsed["appsec_drop_reason"])
				require.Equal(t, "test-rule", events[1].Appsec.MatchedRules[0]["msg"])
			},
		},
		{
			name:             "allowed kind with no matching rule passes",
			expected_load_ok: true,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorMalformedURI)"}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.False(t, responses[0].InBandInterrupt)
				require.Empty(t, events)
			},
		},
		{
			name:             "allow from an in-band-only hook also covers out-of-band",
			expected_load_ok: true,
			inband_pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorMalformedURI)"}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.False(t, responses[0].InBandInterrupt)
				require.Empty(t, events)
			},
		},
		{
			name:             "filter not matching still drops",
			expected_load_ok: true,
			pre_eval: []appsec.Hook{
				{Filter: `req.URL.Path startsWith "/legacy/"`, Apply: []string{"AllowProtocolError(ProtocolErrorMalformedURI)"}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireDropped(t, events, responses)
			},
		},
		{
			name:             "string literal is accepted too",
			expected_load_ok: true,
			pre_eval: []appsec.Hook{
				{Filter: `"malformed_uri" in ProtocolErrors`, Apply: []string{`AllowProtocolError("malformed_uri")`}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.False(t, responses[0].InBandInterrupt)
				require.Empty(t, events)
			},
		},
		{
			name:             "misspelled constant fails at load",
			expected_load_ok: false,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorMalformedUrl)"}},
			},
			input_request: malformedURIRequest(),
		},
		{
			name:             "unknown kind string fails closed",
			expected_load_ok: true,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{`AllowProtocolError("malformed_url")`}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireDropped(t, events, responses)
			},
		},
		{
			name:             "pre_eval SkipProcessing takes precedence",
			expected_load_ok: true,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"SkipProcessing('trusted')"}},
			},
			input_request: malformedURIRequest(),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.False(t, responses[0].InBandInterrupt)
				require.Empty(t, events)
			},
		},
	}

	runTests(t, tests)
}
