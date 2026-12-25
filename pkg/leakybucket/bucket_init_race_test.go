package leakybucket

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

// initGate holds new buckets right before the init of the processor under test.
type initGate struct {
	DumbProcessor
	arrived chan struct{}
	release <-chan struct{}
}

// DeepCopy shares the gate between buckets: LeakRoutine deep-copies the processors.
func (g *initGate) DeepCopy() any { return g }

func (g *initGate) OnBucketInit(_ *BucketFactory) error {
	g.arrived <- struct{}{}
	<-g.release

	return nil
}

// With buckets_routines > 1, several buckets can be initialised at the same time.
//
// A lazily created expression cache is only racy until its first use in the process: this file
// must sort before the other tests using distinct or cancel_on, and -count=N won't help.
func TestConcurrentBucketInit(t *testing.T) {
	const buckets = 8

	// The first event fills a bucket, the second one overflows it unless the processor discards it.
	tests := []struct {
		name       string
		spec       BucketSpec
		secondPath string
	}{
		{"distinct", BucketSpec{Distinct: "evt.Meta.http_path"}, "/first"},
		{"cancel_on", BucketSpec{CancelOnFilter: "evt.Meta.http_path == '/cancel'"}, "/cancel"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := tc.spec
			spec.Name = "test/" + tc.name
			spec.Description = tc.name
			spec.Type = "leaky"
			spec.Capacity = 1
			spec.LeakSpeed = "10m"
			spec.Filter = "true"
			spec.GroupBy = "evt.Meta.source_ip"
			spec.ScopeType = ScopeType{Scope: types.Ip}

			// large enough to never block a bucket, even if the test bails out early
			ret := make(chan pipeline.Event, 2*buckets)
			holders := []BucketFactory{{Spec: spec, ret: ret}}
			require.NoError(t, holders[0].LoadBucket())

			released, release := context.WithCancel(t.Context())
			defer release()

			gate := &initGate{arrived: make(chan struct{}, 2*buckets), release: released.Done()}
			holders[0].processors = append([]Processor{gate}, holders[0].processors...)

			ctx, stop := context.WithCancel(t.Context())
			defer stop()

			store := NewBucketStore()
			pour := func(i int, path string) error {
				_, err := PourItemToHolders(ctx, pipeline.Event{
					Time: time.Now().UTC(),
					Meta: map[string]string{"source_ip": fmt.Sprintf("192.0.2.%d", i), "http_path": path},
				}, holders, store, nil)

				return err
			}

			errs := make(chan error, buckets)

			for i := range buckets {
				go func() { errs <- pour(i, "/first") }()
				// One at a time up to the gate: the bucket name generator is not goroutine-safe either.
				select {
				case <-gate.arrived:
				case err := <-errs:
					require.FailNow(t, "pour returned before the bucket init", "err: %v", err)
				}
			}

			release()

			for range buckets {
				require.NoError(t, <-errs)
			}

			for i := range buckets {
				require.NoError(t, pour(i, tc.secondPath))
			}

			require.Equal(t, buckets, store.Len())

			// every bucket emits exactly one event when it ends, with an alert only if it overflowed
			stop()

			for range buckets {
				require.Nil(t, (<-ret).Overflow.Alert)
			}
		})
	}
}
