package climetrics

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/metrics"
)

func TestAcquisitionWhitelistSource(t *testing.T) {
	for _, tc := range []struct {
		name, source, module, key string
	}{
		{"postoverflow", "", "", ":"},
		{"file", "events.log", "file", "file:events.log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMetricStore()
			store.processPrometheusMetrics([]MetricPoint{{
				Name:   metrics.NodesWlHitsOkMetricName,
				Labels: map[string]string{"source": tc.source, "type": tc.module, "name": "local/demo", "reason": "test"},
				Value:  5,
			}})

			var out bytes.Buffer
			sections := []string{"acquisition"}
			require.NoError(t, store.Format(&out, "no", sections, "human", true))
			if tc.source == "" {
				require.NotRegexp(t, `(?m)^[|│][ \t]*:[ \t]*[|│]`, out.String())
			} else {
				require.Regexp(t, `file:events\.log\s*[|│](?:\s*-\s*[|│]){4}\s*5\s*[|│]`, out.String())
			}

			out.Reset()
			require.NoError(t, store.Format(&out, "no", []string{"acquisition", "whitelists"}, "json", true))
			require.JSONEq(t, `{"acquisition":{"`+tc.key+`":{"whitelisted":5}},"whitelists":{"local/demo":{"test":{"whitelisted":5}}}}`, out.String())
		})
	}
}

func TestAcquisitionKeepsSourceWithReads(t *testing.T) {
	stats := statAcquis{":": {"reads": 3, "whitelisted": 1}}

	var out bytes.Buffer
	stats.Table(&out, "no", true, false)
	require.Regexp(t, `[|│]\s*:\s*[|│]\s*3\s*[|│]`, out.String())
}
