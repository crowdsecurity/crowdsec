package loki_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/crowdsec/pkg/acquisition/modules/loki"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// Two streams write a line every 50ms: one reaches Loki at once, the other a second late.
// With delay_for above that lag, every line of both must be read, once.
func TestStreamingDelayFor(t *testing.T) {
	const (
		lines = 40
		every = 50 * time.Millisecond
		lag   = time.Second
	)

	begin := time.Now()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)

		values := map[string][][]string{}

		for i := range lines {
			ts := begin.Add(time.Duration(i) * every)
			for stream, late := range map[string]time.Duration{"near": 0, "far": lag} {
				if n := ts.UnixNano(); ts.Add(late).Before(now) && n >= start && n < end {
					values[stream] = append(values[stream], []string{strconv.FormatInt(n, 10), fmt.Sprintf("%s %d", stream, i)})
				}
			}
		}

		result := []map[string]any{}
		for stream, v := range values {
			result = append(result, map[string]any{"stream": map[string]string{"cluster": stream}, "values": v})
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "streams", "result": result, "stats": map[string]any{}},
		})
	}))
	defer srv.Close()

	source := loki.Source{}
	config := fmt.Sprintf(`
source: loki
url: %s
query: '{app="traefik"}'
no_ready_check: true
delay_for: 2s
labels:
  type: traefik
`, srv.URL)
	require.NoError(t, source.Configure(t.Context(), []byte(config), log.WithField("type", loki.ModuleName), metrics.AcquisitionMetricsLevelNone))

	out := make(chan pipeline.Event, 4*lines)
	acquisTomb := tomb.Tomb{}
	require.NoError(t, source.StreamingAcquisition(t.Context(), out, &acquisTomb))

	// The client polls less and less often while Loki has nothing, so the first lines take a while.
	require.Eventually(t, func() bool { return len(out) >= 2*lines }, 20*time.Second, 50*time.Millisecond)
	time.Sleep(500 * time.Millisecond) // would show lines read twice
	acquisTomb.Kill(nil)
	require.NoError(t, acquisTomb.Wait())
	close(out)

	read := map[string]int{}
	for evt := range out {
		read[evt.Line.Raw]++
	}

	require.Len(t, read, 2*lines)

	for l, n := range read {
		require.Equal(t, 1, n, l)
	}
}
