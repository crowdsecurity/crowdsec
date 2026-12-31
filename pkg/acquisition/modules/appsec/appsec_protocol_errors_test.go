package appsecacquisition

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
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

// argsLimit makes coraza drop every argument past the second in-band.
var argsLimit = []string{"SecArgumentsLimit 2"}

func tooManyArgsRequest(query string, body string) appsec.ParsedRequest {
	req := appsec.ParsedRequest{
		ClientIP:    "1.2.3.4",
		RemoteAddr:  "127.0.0.1",
		Method:      "GET",
		URI:         "/?" + query,
		HTTPRequest: &http.Request{Host: "example.com"},
	}

	if body != "" {
		req.Method = "POST"
		req.Headers = http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}
		req.Body = []byte(body)
	}

	return req
}

func requireTooManyArgsDropped(t *testing.T, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
	t.Helper()

	require.Len(t, responses, 1)
	require.True(t, responses[0].InBandInterrupt)
	require.Equal(t, appsec.BanRemediation, responses[0].Action)
	require.Len(t, events, 2)
	require.Equal(t, "protocol error: too_many_args", events[1].Parsed["appsec_drop_reason"])
	// Only the synthetic drop "rule": rule1 would have missed foo, it was truncated.
	require.Len(t, events[1].Appsec.MatchedRules, 1)
	require.Equal(t, "protocol error: too_many_args", events[1].Appsec.MatchedRules[0]["name"])
}

func TestAppsecProtocolErrorTooManyArgs(t *testing.T) {
	tests := []appsecRuleTest{
		{
			name:                "query args over the limit are dropped",
			expected_load_ok:    true,
			inband_rules:        argsRule,
			inband_native_rules: argsLimit,
			input_request:       tooManyArgsRequest("a=1&b=2&foo=MALICIOUS", ""),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, statusCode int) {
				requireTooManyArgsDropped(t, events, responses)
				require.Equal(t, http.StatusForbidden, statusCode)
			},
		},
		{
			name:                "body args over the limit are dropped",
			expected_load_ok:    true,
			inband_rules:        argsRule,
			inband_native_rules: argsLimit,
			input_request:       tooManyArgsRequest("", "a=1&b=2&foo=MALICIOUS"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireTooManyArgsDropped(t, events, responses)
			},
		},
		{
			name:                "args at the limit pass",
			expected_load_ok:    true,
			inband_native_rules: argsLimit,
			input_request:       tooManyArgsRequest("a=1&b=2", "c=3&d=4"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.False(t, responses[0].InBandInterrupt)
				require.Empty(t, events)
			},
		},
		{
			name:                "allowed in pre_eval goes through WAF evaluation",
			expected_load_ok:    true,
			inband_rules:        argsRule,
			inband_native_rules: argsLimit,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorTooManyArgs)"}},
			},
			input_request: tooManyArgsRequest("foo=MALICIOUS&a=1&b=2", "c=3&d=4&e=5"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.True(t, responses[0].InBandInterrupt)
				require.Len(t, events, 2)
				require.Empty(t, events[1].Parsed["appsec_drop_reason"])
				require.Equal(t, "test-rule", events[1].Appsec.MatchedRules[0]["msg"])
			},
		},
		{
			name:                "allowing another kind still drops",
			expected_load_ok:    true,
			inband_rules:        argsRule,
			inband_native_rules: argsLimit,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorMalformedURI)"}},
			},
			input_request: tooManyArgsRequest("a=1&b=2&foo=MALICIOUS", ""),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireTooManyArgsDropped(t, events, responses)
			},
		},
		{
			name:             "SetArgumentsLimit overrides the rules, in both bands",
			expected_load_ok: true,
			inband_rules:     argsRule,
			// Would let the request through without the helper.
			inband_native_rules: []string{"SecArgumentsLimit 1000"},
			on_load: []appsec.Hook{
				{Apply: []string{"SetArgumentsLimit(2)"}},
			},
			input_request: tooManyArgsRequest("a=1&b=2&foo=MALICIOUS", ""),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.True(t, responses[0].InBandInterrupt)
				require.Len(t, events, 3)
				require.Equal(t, "protocol error: too_many_args", events[1].Parsed["appsec_drop_reason"])
				require.Equal(t, "protocol error: too_many_args", events[2].Parsed["appsec_drop_reason"])
				require.True(t, events[2].Appsec.HasOutBandMatches)
			},
		},
	}

	runTests(t, tests)
}

// jsonBodyProcessor reads application/json bodies as JSON, as the hub's rules do.
var jsonBodyProcessor = []string{
	`SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:9000,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"`,
}

var jsonFieldRule = []appsec_rule.CustomRule{
	{
		Name:      "rule1",
		Zones:     []string{"BODY_ARGS"},
		Variables: []string{"json.foo"},
		Match:     appsec_rule.Match{Type: "contains", Value: "MALICIOUS"},
	},
}

const jsonField = `"foo":"MALICIOUS"`

func jsonRequest(body string) appsec.ParsedRequest {
	return appsec.ParsedRequest{
		ClientIP:    "1.2.3.4",
		RemoteAddr:  "127.0.0.1",
		Method:      "POST",
		URI:         "/",
		Headers:     http.Header{"Content-Type": []string{"application/json"}},
		Body:        []byte(body),
		HTTPRequest: &http.Request{Host: "example.com"},
	}
}

func nestedArrays(depth int) string {
	return strings.Repeat("[", depth) + strings.Repeat("]", depth)
}

func requireJSONTooComplexDropped(t *testing.T, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
	t.Helper()

	require.Len(t, responses, 1)
	require.True(t, responses[0].InBandInterrupt)
	require.Equal(t, appsec.BanRemediation, responses[0].Action)
	require.Len(t, events, 2)
	require.Equal(t, "protocol error: json_too_complex", events[1].Parsed["appsec_drop_reason"])
	// Only the synthetic drop "rule": rule1 never saw foo, the body was not read that far.
	require.Len(t, events[1].Appsec.MatchedRules, 1)
	require.Equal(t, "protocol error: json_too_complex", events[1].Appsec.MatchedRules[0]["name"])
}

func requireRuleMatched(t *testing.T, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
	t.Helper()

	require.Len(t, responses, 1)
	require.True(t, responses[0].InBandInterrupt)
	require.Len(t, events, 2)
	require.Empty(t, events[1].Parsed["appsec_drop_reason"])
	require.Equal(t, "test-rule", events[1].Appsec.MatchedRules[0]["msg"])
}

func requirePassed(t *testing.T, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
	t.Helper()

	require.Len(t, responses, 1)
	require.False(t, responses[0].InBandInterrupt)
	require.Empty(t, events)
}

func TestAppsecProtocolErrorJSONTooComplex(t *testing.T) {
	tests := []appsecRuleTest{
		{
			name:                "field after a body over the flattening budget is dropped",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{"d":` + nestedArrays(100) + `,` + jsonField + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, statusCode int) {
				requireJSONTooComplexDropped(t, events, responses)
				require.Equal(t, http.StatusForbidden, statusCode)
			},
		},
		{
			name:                "field after a long name over the flattening budget is dropped",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{"` + strings.Repeat("k", 3000) + `":[1,2,3,4,5,6,7,8,9],` + jsonField + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireJSONTooComplexDropped(t, events, responses)
			},
		},
		{
			name:                "field after a body over the depth limit is dropped",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{"d":` + nestedArrays(1100) + `,` + jsonField + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireJSONTooComplexDropped(t, events, responses)
			},
		},
		{
			name:                "too complex body with no rules is dropped",
			expected_load_ok:    true,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{"d":` + nestedArrays(100) + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireJSONTooComplexDropped(t, events, responses)
			},
		},
		{
			name:                "rule matching before the limit wins",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{` + jsonField + `,"d":` + nestedArrays(100) + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireRuleMatched(t, events, responses)
			},
		},
		{
			name:                "nested body under the limits passes",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{"d":` + nestedArrays(60) + `,"foo":"harmless"}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requirePassed(t, events, responses)
			},
		},
		{
			name:                "invalid JSON is not json_too_complex",
			expected_load_ok:    true,
			inband_native_rules: jsonBodyProcessor,
			input_request:       jsonRequest(`{"foo":`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requirePassed(t, events, responses)
			},
		},
		{
			name:             "too complex body not read as JSON passes",
			expected_load_ok: true,
			input_request:    jsonRequest(`{"d":` + nestedArrays(100) + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requirePassed(t, events, responses)
			},
		},
		{
			name:                "allowed in pre_eval goes through WAF evaluation",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorJSONTooComplex)"}},
			},
			input_request: jsonRequest(`{"d":` + nestedArrays(100) + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requirePassed(t, events, responses)
			},
		},
		{
			name:                "allowing another kind still drops",
			expected_load_ok:    true,
			inband_rules:        jsonFieldRule,
			inband_native_rules: jsonBodyProcessor,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorTooManyArgs)"}},
			},
			input_request: jsonRequest(`{"d":` + nestedArrays(100) + `,` + jsonField + `}`),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireJSONTooComplexDropped(t, events, responses)
			},
		},
	}

	runTests(t, tests)
}

var multipartFieldRule = []appsec_rule.CustomRule{
	{
		Name:      "rule1",
		Zones:     []string{"BODY_ARGS"},
		Variables: []string{"foo"},
		Match:     appsec_rule.Match{Type: "contains", Value: "MALICIOUS"},
	},
}

const (
	multipartField = "--b\r\nContent-Disposition: form-data; name=\"foo\"\r\n\r\nMALICIOUS\r\n"
	multipartEnd   = "--b--\r\n"
	// A header line with no colon: coraza stops reading the body there.
	badPartHeader = "--b\r\nnot a header\r\n\r\nx\r\n"
)

func multipartRequest(body string) appsec.ParsedRequest {
	return appsec.ParsedRequest{
		ClientIP:    "1.2.3.4",
		RemoteAddr:  "127.0.0.1",
		Method:      "POST",
		URI:         "/",
		Headers:     http.Header{"Content-Type": []string{"multipart/form-data; boundary=b"}},
		Body:        []byte(body),
		HTTPRequest: &http.Request{Host: "example.com"},
	}
}

func requireInvalidMultipartDropped(t *testing.T, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
	t.Helper()

	require.Len(t, responses, 1)
	require.True(t, responses[0].InBandInterrupt)
	require.Equal(t, appsec.BanRemediation, responses[0].Action)
	// Multipart is parsed without a ctl rule, so the out-of-band pass drops it too.
	require.Len(t, events, 3)

	for _, evt := range events[1:] {
		require.Equal(t, "protocol error: invalid_multipart", evt.Parsed["appsec_drop_reason"])
		// Only the synthetic drop "rule": rule1 never saw foo.
		require.Len(t, evt.Appsec.MatchedRules, 1)
		require.Equal(t, "protocol error: invalid_multipart", evt.Appsec.MatchedRules[0]["name"])
	}
}

func TestAppsecProtocolErrorInvalidMultipart(t *testing.T) {
	tests := []appsecRuleTest{
		{
			name:             "field after a bad part header is dropped",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			input_request:    multipartRequest(badPartHeader + multipartField + multipartEnd),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, statusCode int) {
				requireInvalidMultipartDropped(t, events, responses)
				require.Equal(t, http.StatusForbidden, statusCode)
			},
		},
		{
			name:             "cut-off file part is dropped",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			input_request:    multipartRequest("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n" + "foo=MALICIOUS"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireInvalidMultipartDropped(t, events, responses)
			},
		},
		{
			name:             "malformed Content-Disposition is dropped",
			expected_load_ok: true,
			input_request:    multipartRequest("--b\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\nx\r\n" + multipartEnd),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireInvalidMultipartDropped(t, events, responses)
			},
		},
		{
			name:             "rule matching before the bad part wins",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			input_request:    multipartRequest(multipartField + badPartHeader + multipartEnd),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.True(t, responses[0].InBandInterrupt)
				require.Len(t, events, 3)
				require.Empty(t, events[1].Parsed["appsec_drop_reason"])
				require.Equal(t, "test-rule", events[1].Appsec.MatchedRules[0]["msg"])
				// No out-of-band rule to win there.
				require.Equal(t, "protocol error: invalid_multipart", events[2].Parsed["appsec_drop_reason"])
			},
		},
		{
			name:             "well-formed multipart passes",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			input_request:    multipartRequest("--b\r\nContent-Disposition: form-data; name=\"foo\"\r\n\r\nharmless\r\n" + multipartEnd),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requirePassed(t, events, responses)
			},
		},
		{
			name:             "allowed in pre_eval goes through WAF evaluation",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorInvalidMultipart)"}},
			},
			input_request: multipartRequest(badPartHeader + multipartEnd),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requirePassed(t, events, responses)
			},
		},
		{
			name:             "allowing another kind still drops",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			pre_eval: []appsec.Hook{
				{Filter: "1 == 1", Apply: []string{"AllowProtocolError(ProtocolErrorJSONTooComplex)"}},
			},
			input_request: multipartRequest(badPartHeader + multipartField + multipartEnd),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireInvalidMultipartDropped(t, events, responses)
			},
		},
	}

	runTests(t, tests)
}

// duplicateContentTypeRequest is parsed from an HTTP request, as that is where the error is detected.
func duplicateContentTypeRequest(t *testing.T, uri string) appsec.ParsedRequest {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewBufferString("foo=MALICIOUS"))
	require.NoError(t, err)

	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set(appsec.IPHeaderName, "1.2.3.4")
	r.Header.Set(appsec.URIHeaderName, uri)
	r.Header.Set(appsec.VerbHeaderName, http.MethodPost)
	r.Header.Set(appsec.HostHeaderName, "example.com")
	r.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Add("Content-Type", "text/plain")

	parsed, err := appsec.NewParsedRequestFromRequest(r, log.WithField("test", t.Name()), appsec.BodySettings{})
	require.NoError(t, err)

	return parsed
}

func TestAppsecProtocolErrorDuplicateContentType(t *testing.T) {
	const reason = "protocol error: duplicate_content_type"

	allow := []appsec.Hook{
		{Filter: "ProtocolErrorDuplicateContentType in ProtocolErrors", Apply: []string{"AllowProtocolError(ProtocolErrorDuplicateContentType)"}},
	}

	requireDroppedFor := func(t *testing.T, reason string, events []pipeline.Event, responses []appsec.AppsecTempResponse) {
		t.Helper()

		require.Len(t, responses, 1)
		require.True(t, responses[0].InBandInterrupt)
		require.Equal(t, appsec.BanRemediation, responses[0].Action)
		require.Len(t, events, 3)

		for _, evt := range events[1:] {
			require.Equal(t, reason, evt.Parsed["appsec_drop_reason"])
			// Only the synthetic drop "rule", rule1 never ran.
			require.Len(t, evt.Appsec.MatchedRules, 1)
			require.Equal(t, reason, evt.Appsec.MatchedRules[0]["name"])
		}
	}

	tests := []appsecRuleTest{
		{
			name:             "dropped by default in both bands, before rules run",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			input_request:    duplicateContentTypeRequest(t, "/"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, statusCode int) {
				requireDroppedFor(t, reason, events, responses)
				require.Equal(t, http.StatusForbidden, statusCode)
			},
		},
		{
			name:             "allowed in pre_eval goes through WAF evaluation",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			pre_eval:         allow,
			input_request:    duplicateContentTypeRequest(t, "/"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				require.Len(t, responses, 1)
				require.True(t, responses[0].InBandInterrupt)
				require.Len(t, events, 2)
				require.Empty(t, events[1].Parsed["appsec_drop_reason"])
				require.Equal(t, "test-rule", events[1].Appsec.MatchedRules[0]["msg"])
			},
		},
		{
			name:             "allowing it does not allow a malformed URI in the same request",
			expected_load_ok: true,
			inband_rules:     multipartFieldRule,
			pre_eval:         allow,
			input_request:    duplicateContentTypeRequest(t, "/%zz"),
			output_asserts: func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
				requireDroppedFor(t, "protocol error: malformed_uri", events, responses)
			},
		},
	}

	runTests(t, tests)
}
