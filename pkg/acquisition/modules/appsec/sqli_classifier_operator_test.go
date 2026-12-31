package appsecacquisition

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule"
	"github.com/crowdsecurity/crowdsec/pkg/exprhelpers"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
	"github.com/crowdsecurity/crowdsec/pkg/sqlidetect/sqlidetecttest"
)

func TestSQLIClassifierOperator(t *testing.T) {
	// a model flagging any input containing a SQL keyword
	blob := sqlidetecttest.Spec{
		Symbols:   []string{"KEYWORD", "QUOTE"},
		IDF:       []float32{1},
		Threshold: 0.5,
		Vocab:     map[string]int32{"KEYWORD": 0},
		Nodes:     []sqlidetecttest.Node{{Right: 2, Feat: 0, Val: 0}, sqlidetecttest.Leaf(0), sqlidetecttest.Leaf(1)},
		Roots:     []uint32{0},
	}.Blob()

	dataDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "models"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "models", "keyword.bin"), blob, 0o644))
	require.NoError(t, exprhelpers.Init(nil))
	require.NoError(t, exprhelpers.FileInit(dataDir, "models/keyword.bin", exprhelpers.SQLIClassifierDataType))

	request := func(id string) appsec.ParsedRequest {
		return appsec.ParsedRequest{
			ClientIP:    "1.2.3.4",
			RemoteAddr:  "127.0.0.1",
			Method:      "GET",
			URI:         "/?id=" + url.QueryEscape(id),
			Args:        url.Values{"id": []string{id}},
			HTTPRequest: &http.Request{Host: "example.com"},
		}
	}

	rule := func(model string) []appsec_rule.CustomRule {
		return []appsec_rule.CustomRule{{
			Name:      "rule1",
			Zones:     []string{"ARGS"},
			Variables: []string{"id"},
			Match:     appsec_rule.Match{Type: "classifierSQL", Value: model},
		}}
	}

	matched := func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
		require.Len(t, events, 2)
		require.True(t, events[1].Appsec.HasInBandMatches)
		require.Len(t, responses, 1)
		require.True(t, responses[0].InBandInterrupt)
	}

	blocked := func(_ []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
		require.Len(t, responses, 1)
		require.True(t, responses[0].InBandInterrupt)
	}

	notMatched := func(events []pipeline.Event, responses []appsec.AppsecTempResponse, _ appsec.BodyResponse, _ int) {
		require.Empty(t, events)
		require.Len(t, responses, 1)
		require.False(t, responses[0].InBandInterrupt)
	}

	runTests(t, []appsecRuleTest{
		{
			name:             "injection",
			expected_load_ok: true,
			inband_rules:     rule("keyword.bin"),
			input_request:    request("1' OR '1'='1"),
			output_asserts:   matched,
		},
		{
			name:             "benign",
			expected_load_ok: true,
			inband_rules:     rule("keyword.bin"),
			input_request:    request("hello world"),
			output_asserts:   notMatched,
		},
		{
			name:                "seclang rule",
			expected_load_ok:    true,
			inband_native_rules: []string{`SecRule ARGS:id "@classifierDetectSQLi keyword.bin" "id:1,phase:1,deny,log"`},
			input_request:       request("1 OR 1=1"),
			output_asserts:      blocked,
		},
		{
			name:             "model not loaded",
			expected_load_ok: false,
			inband_rules:     rule("nope.bin"),
		},
		{
			name:                "no model name",
			expected_load_ok:    false,
			inband_native_rules: []string{`SecRule ARGS:id "@classifierDetectSQLi" "id:1,phase:1,deny,log"`},
		},
	})
}
