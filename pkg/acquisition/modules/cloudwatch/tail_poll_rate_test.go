package cloudwatchacquisition

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// fakeLogs serves the two calls the tailer makes. Like CloudWatch Logs, GetLogEvents always
// returns a nextForwardToken, and returns the token it was given when there is nothing new.
// It can also return empty pages with a new token before pending events, as the real API may.
// localstack can't be used here: the test needs the number of GetLogEvents calls.
type fakeLogs struct {
	mu        sync.Mutex
	events    []string
	gaps      map[int]int // event index -> empty pages to return before it
	getEvents atomic.Int64
}

func (f *fakeLogs) add(msgs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, msgs...)
}

func (f *fakeLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)

	now := time.Now().UnixMilli()
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")

	switch op := r.Header.Get("X-Amz-Target"); {
	case strings.HasSuffix(op, ".DescribeLogStreams"):
		_ = json.NewEncoder(w).Encode(map[string]any{"logStreams": []map[string]any{{
			"logStreamName": "test-stream", "creationTime": now - 3600000,
			"lastEventTimestamp": now, "lastIngestionTime": now,
		}}})
	case strings.HasSuffix(op, ".GetLogEvents"):
		f.getEvents.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()

		from := 0
		if tok, _ := req["nextToken"].(string); tok != "" {
			from, _ = strconv.Atoi(strings.Split(strings.TrimPrefix(tok, "f/"), "/")[0])
		}

		if n := f.gaps[from]; n > 0 && from < len(f.events) {
			f.gaps[from] = n - 1
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events":            []any{},
				"nextForwardToken":  fmt.Sprintf("f/%d/gap%d", from, n),
				"nextBackwardToken": fmt.Sprintf("b/%d", from),
			})

			return
		}

		end := len(f.events)
		if l, ok := req["limit"].(float64); ok && from+int(l) < end {
			end = from + int(l)
		}

		evs := []map[string]any{}
		for i := from; i < end; i++ {
			evs = append(evs, map[string]any{"timestamp": now, "ingestionTime": now, "message": f.events[i]})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"events":            evs,
			"nextForwardToken":  fmt.Sprintf("f/%d", from+len(evs)),
			"nextBackwardToken": fmt.Sprintf("b/%d", from),
		})
	default:
		http.Error(w, "unsupported "+op, http.StatusBadRequest)
	}
}

// A tailed stream is read once per poll_stream_interval (plus one call per extra page),
// not in a loop, and events added while tailing are still delivered once, in order.
func TestTailPollRate(t *testing.T) {
	tests := []struct {
		name     string
		extraCfg string
		gaps     map[int]int
		maxCalls int64 // 6 polls in 6s, plus paging
	}{
		{name: "one page per poll", maxCalls: 20},
		{name: "backlog larger than a page", extraCfg: "getlogeventspages_limit: 1", maxCalls: 30},
		// read through empty pages in one poll: stopping at the first one would need 5 polls
		// and miss the 3s window for lines 3-4
		{name: "empty pages before new events", gaps: map[int]int{2: 4}, maxCalls: 20},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeLogs{gaps: tc.gaps}
			fake.add("line 1", "line 2")

			srv := httptest.NewServer(fake)
			defer srv.Close()

			t.Setenv("AWS_ENDPOINT_FORCE", srv.URL)
			t.Setenv("AWS_ACCESS_KEY_ID", "test")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			logger := logrus.New().WithField("test", tc.name)

			cw := Source{}
			require.NoError(t, cw.Configure(ctx, []byte(`
source: cloudwatch
aws_region: us-east-1
group_name: test-group
stream_name: test-stream
poll_new_stream_interval: 1s
poll_stream_interval: 1s
`+tc.extraCfg+`
labels:
  type: test
`), logger, metrics.AcquisitionMetricsLevelNone))

			out := make(chan pipeline.Event)
			acq := tomb.Tomb{}
			acq.Go(func() error { return cw.StreamingAcquisition(ctx, out, &acq) })

			var (
				gotMu sync.Mutex
				got   []string
			)

			drain := tomb.Tomb{}
			drain.Go(func() error {
				for {
					select {
					case ev := <-out:
						gotMu.Lock()
						got = append(got, ev.Line.Raw)
						gotMu.Unlock()
					case <-drain.Dying():
						return nil
					}
				}
			})

			time.Sleep(3 * time.Second)
			fake.add("line 3", "line 4")
			time.Sleep(3 * time.Second)

			calls := fake.getEvents.Load()

			// acq is not awaited: WatchLogGroupForStreams can block on its send to the stream
			// manager once that has stopped, independent of this test. calls is already read
			// and got is read once the drain is dead, so neither depends on acq stopping.
			acq.Kill(nil)
			drain.Kill(nil)
			_ = drain.Wait()

			gotMu.Lock()
			defer gotMu.Unlock()

			require.Equal(t, []string{"line 1", "line 2", "line 3", "line 4"}, got)
			require.LessOrEqual(t, calls, tc.maxCalls, "GetLogEvents calls in 6s")
		})
	}
}
