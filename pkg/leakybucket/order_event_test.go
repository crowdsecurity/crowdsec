package leakybucket

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// slowFirstOverflow leaves the next bucket plenty of time to overtake the first one.
type slowFirstOverflow struct {
	DumbProcessor
	calls *atomic.Int32
}

func (p *slowFirstOverflow) OnBucketOverflow(_ *BucketFactory, _ *Leaky, alert pipeline.RuntimeAlert, queue *pipeline.Queue) (pipeline.RuntimeAlert, *pipeline.Queue) {
	if p.calls.Add(1) == 1 {
		time.Sleep(200 * time.Millisecond)
	}

	return alert, queue
}

// With -order-event, successive buckets of the same key must reach the blackhole
// in log order, or it discards the wrong overflow.
func TestOrderEventBlackhole(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		offsets  []time.Duration
		expected []time.Duration
	}{
		{
			name:     "second overflow is blackholed, not the first",
			offsets:  []time.Duration{0, 30 * time.Second},
			expected: []time.Duration{0},
		},
		{
			name:     "both overflows pass once the blackhole expired",
			offsets:  []time.Duration{0, 2 * time.Minute},
			expected: []time.Duration{0, 2 * time.Minute},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := make(chan pipeline.Event, len(tc.offsets))
			holder := BucketFactory{
				Spec: BucketSpec{
					Name:        "test_order_blackhole",
					Description: "test_order_blackhole",
					Type:        "trigger",
					Filter:      "true",
					Blackhole:   "1m",
				},
				ret:        out,
				orderEvent: true,
			}
			require.NoError(t, holder.LoadBucket())
			require.NoError(t, holder.Validate())

			holder.processors = append([]Processor{&slowFirstOverflow{calls: &atomic.Int32{}}}, holder.processors...)

			store := NewBucketStore()

			for _, offset := range tc.offsets {
				ts, err := start.Add(offset).MarshalText()
				require.NoError(t, err)

				evt := pipeline.Event{
					ExpectMode:    pipeline.TIMEMACHINE,
					MarshaledTime: string(ts),
					Meta:          map[string]string{"source_ip": "192.0.2.1"},
				}

				_, err = PourItemToHolders(t.Context(), evt, []BucketFactory{holder}, store, nil)
				require.NoError(t, err)
			}

			var passed []string

			for range tc.offsets {
				select {
				case evt := <-out:
					// a discarded overflow only carries the bucket key
					if evt.Overflow.Alert != nil {
						passed = append(passed, evt.MarshaledTime)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for overflow")
				}
			}

			var expected []string

			for _, offset := range tc.expected {
				ts, err := start.Add(offset).MarshalText()
				require.NoError(t, err)

				expected = append(expected, string(ts))
			}

			require.Equal(t, expected, passed)
		})
	}
}
