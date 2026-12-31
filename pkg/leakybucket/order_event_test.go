package leakybucket

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// constantName replaces the global name generator, which is not safe for the
// concurrent bucket creation done here.
type constantName string

func (n constantName) Generate() string { return string(n) }

// pourRecorder tracks which events are fully processed, and whether two events
// with the same partition key were ever processed at the same time.
type pourRecorder struct {
	DumbProcessor
	active    sync.Map // partition keys being processed
	processed sync.Map // ids of processed events
	overlap   atomic.Bool
}

// DeepCopy shares the recorder: each bucket gets a deep copy of its processors.
func (r *pourRecorder) DeepCopy() any { return r }

func (r *pourRecorder) OnBucketPour(_ *BucketFactory, msg pipeline.Event, l *Leaky) *pipeline.Event {
	if _, busy := r.active.LoadOrStore(l.Mapkey, true); busy {
		r.overlap.Store(true)
	}

	return &msg
}

func (r *pourRecorder) AfterBucketPour(_ *BucketFactory, msg pipeline.Event, l *Leaky) *pipeline.Event {
	// leave time for a pourer that doesn't wait to return, or to pour again
	time.Sleep(100 * time.Microsecond)
	r.processed.Store(msg.Meta["id"], true)
	r.active.Delete(l.Mapkey)

	return &msg
}

// With orderEvent, PourItemToHolders returns once the event is processed, and a
// partition key gets one event at a time, however many routines are pouring.
func TestOrderEventConcurrentPours(t *testing.T) {
	const (
		pourers   = 8
		perPourer = 50
	)

	tests := []struct {
		name    string
		mode    int
		groupBy string
		step    time.Duration // log time between two events
	}{
		{name: "distinct keys, live", mode: pipeline.LIVE, groupBy: "evt.Meta.id"},
		{name: "distinct keys, time machine", mode: pipeline.TIMEMACHINE, groupBy: "evt.Meta.id"},
		{name: "same key, live", mode: pipeline.LIVE, groupBy: "'same'"},
		// a step longer than the bucket duration: each event replaces the bucket, so
		// only orderEvent keeps the old and new ones from working at the same time
		{name: "same key, expiring buckets", mode: pipeline.TIMEMACHINE, groupBy: "'same'", step: 24 * time.Hour},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oldSeed := seed
			seed = constantName("test")
			t.Cleanup(func() { seed = oldSeed })

			recorder := &pourRecorder{}
			holders := []BucketFactory{{Spec: BucketSpec{
				Name: "ordered", Description: "ordered", Type: "leaky",
				Capacity: 1000, LeakSpeed: "1m", Filter: "true", GroupBy: tc.groupBy,
			}}}
			// a bucket sends one last event when the test context ends: never block it
			holders[0].ret = make(chan pipeline.Event, 2*pourers*perPourer)
			require.NoError(t, holders[0].LoadBucket())
			holders[0].orderEvent = true
			holders[0].processors = append(holders[0].processors, recorder)

			var (
				wg    sync.WaitGroup
				store = NewBucketStore()
				start = make(chan struct{})
				errs  [pourers]error
				early [pourers]int // events not processed yet when the pour returned
			)

			for p := range pourers {
				wg.Go(func() {
					<-start

					for i := range perPourer {
						n := i*pourers + p
						id := strconv.Itoa(n)
						evt := pipeline.Event{
							ExpectMode:    tc.mode,
							MarshaledTime: time.Unix(0, 0).UTC().Add(time.Duration(n) * tc.step).Format(time.RFC3339),
							Meta:          map[string]string{"id": id},
						}

						if _, errs[p] = PourItemToHolders(t.Context(), evt, holders, store, nil); errs[p] != nil {
							return
						}

						if _, ok := recorder.processed.Load(id); !ok {
							early[p]++
						}
					}
				})
			}

			close(start)
			wg.Wait()

			for p := range pourers {
				require.NoError(t, errs[p])
				require.Zero(t, early[p], "pours returned before the event was processed")
			}

			require.False(t, recorder.overlap.Load(), "two events of the same key were processed at the same time")
		})
	}
}

// bucketRecorder counts the events received by each bucket.
type bucketRecorder struct {
	DumbProcessor
	mu     sync.Mutex
	events map[*Leaky]int
}

func (r *bucketRecorder) DeepCopy() any { return r }

func (r *bucketRecorder) OnBucketPour(_ *BucketFactory, msg pipeline.Event, l *Leaky) *pipeline.Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.events[l]++

	return &msg
}

// Pourers waiting for their turn while the bucket expires must all use its
// replacement: splitting the burst over several buckets loses the overflow.
func TestOrderEventBurstAfterExpiry(t *testing.T) {
	const pourers = 8

	oldSeed := seed
	seed = constantName("test")
	t.Cleanup(func() { seed = oldSeed })

	recorder := &bucketRecorder{events: make(map[*Leaky]int)}
	holders := []BucketFactory{{Spec: BucketSpec{
		Name: "burst", Description: "burst", Type: "leaky",
		Capacity: 1000, LeakSpeed: "1s", Filter: "true", GroupBy: "'same'",
	}}}
	holders[0].ret = make(chan pipeline.Event, 2*(pourers+1))
	require.NoError(t, holders[0].LoadBucket())
	holders[0].orderEvent = true
	holders[0].processors = append(holders[0].processors, recorder)

	store := NewBucketStore()
	pour := func(ts time.Time) error {
		_, err := PourItemToHolders(t.Context(), pipeline.Event{
			ExpectMode:    pipeline.TIMEMACHINE,
			MarshaledTime: ts.Format(time.RFC3339),
		}, holders, store, nil)

		return err
	}

	first := time.Unix(0, 0).UTC()
	require.NoError(t, pour(first))

	// make every pourer queue behind the lock while the expired bucket is still stored
	order := getPourOrder(holders[0].BucketKey("same"))
	order.mu.Lock()

	var (
		wg   sync.WaitGroup
		errs [pourers]error
	)

	for p := range pourers {
		wg.Go(func() { errs[p] = pour(first.Add(24 * time.Hour)) })
	}

	time.Sleep(50 * time.Millisecond)
	order.mu.Unlock()
	wg.Wait()

	for _, err := range errs {
		require.NoError(t, err)
	}

	counts := make([]int, 0, len(recorder.events))
	for _, n := range recorder.events {
		counts = append(counts, n)
	}

	require.ElementsMatch(t, []int{1, pourers}, counts, "the burst was split over several buckets")
}
