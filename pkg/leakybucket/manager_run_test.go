package leakybucket

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func expectBucketCount(bucketStore *BucketStore, expected int) error {
	count := bucketStore.Len()

	if count != expected {
		return fmt.Errorf("expected %d live buckets, got %d", expected, count)
	}

	return nil
}

func TestGCandDump(t *testing.T) {
	var (
		bucketStore = NewBucketStore()
		ctx         = t.Context()
	)

	Holders := []BucketFactory{
		// one overflowing soon + bh
		{
			Spec: BucketSpec{
				Name:        "test_counter_fast",
				Description: "test_counter_fast",
				Debug:       true,
				Type:        "counter",
				Capacity:    -1,
				Duration:    "0.5s",
				Blackhole:   "1m",
				Filter:      "true",
			},
		},
		// one long counter
		{
			Spec: BucketSpec{
				Name:        "test_counter_slow",
				Description: "test_counter_slow",
				Debug:       true,
				Type:        "counter",
				Capacity:    -1,
				Duration:    "10m",
				Filter:      "true",
			},
		},
		// slow leaky
		{
			Spec: BucketSpec{
				Name:        "test_leaky_slow",
				Description: "test_leaky_slow",
				Debug:       true,
				Type:        "leaky",
				Capacity:    5,
				LeakSpeed:   "10m",
				Filter:      "true",
			},
		},
	}

	for idx := range Holders {
		if err := Holders[idx].LoadBucket(); err != nil {
			t.Fatalf("while loading (%d/%d): %s", idx, len(Holders), err)
		}

		if err := Holders[idx].Validate(); err != nil {
			t.Fatalf("while validating (%d/%d): %s", idx, len(Holders), err)
		}
	}

	log.Info("Pouring to bucket")

	in := pipeline.Event{Parsed: map[string]string{"something": "something"}}
	// pour an item that will go to leaky + counter
	ok, err := PourItemToHolders(ctx, in, Holders, bucketStore, nil)
	if err != nil {
		t.Fatalf("while pouring item: %s", err)
	}

	if !ok {
		t.Fatal("didn't pour item")
	}

	time.Sleep(2 * time.Second)

	if err := expectBucketCount(bucketStore, 3); err != nil {
		t.Fatal(err)
	}

	log.Info("Bucket GC")

	// call garbage collector
	GarbageCollectBuckets(time.Now().UTC(), bucketStore)

	if err := expectBucketCount(bucketStore, 1); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownBuckets(t *testing.T) {
	var (
		bucketStore = NewBucketStore()
		Holders     = []BucketFactory{
			// one long counter
			{
				Spec: BucketSpec{
					Name:        "test_counter_slow",
					Description: "test_counter_slow",
					Debug:       true,
					Type:        "counter",
					Capacity:    -1,
					Duration:    "10m",
					Filter:      "true",
				},
			},
			// slow leaky
			{
				Spec: BucketSpec{
					Name:        "test_leaky_slow",
					Description: "test_leaky_slow",
					Debug:       true,
					Type:        "leaky",
					Capacity:    5,
					LeakSpeed:   "10m",
					Filter:      "true",
				},
			},
		}
	)

	for idx := range Holders {
		if err := Holders[idx].LoadBucket(); err != nil {
			t.Fatalf("while loading (%d/%d): %s", idx, len(Holders), err)
		}

		if err := Holders[idx].Validate(); err != nil {
			t.Fatalf("while validating (%d/%d): %s", idx, len(Holders), err)
		}
	}

	log.Info("Pouring to bucket")

	in := pipeline.Event{Parsed: map[string]string{"something": "something"}}
	// pour an item that will go to leaky + counter
	ctx, cancel := context.WithCancel(t.Context())
	ok, err := PourItemToHolders(ctx, in, Holders, bucketStore, nil)
	if err != nil {
		t.Fatalf("while pouring item : %s", err)
	}

	if !ok {
		t.Fatal("didn't pour item")
	}

	time.Sleep(1 * time.Second)

	if err := expectBucketCount(bucketStore, 2); err != nil {
		t.Fatal(err)
	}

	cancel()

	time.Sleep(2 * time.Second)

	if err := expectBucketCount(bucketStore, 2); err != nil {
		t.Fatal(err)
	}
}

func newTestHolder(t *testing.T, spec BucketSpec, ret chan pipeline.Event) (BucketFactory, *test.Hook) {
	t.Helper()
	holder := BucketFactory{
		Spec: spec,
		ret:  ret,
	}
	require.NoError(t, holder.LoadBucket())
	require.NoError(t, holder.Validate())

	nullLog, hook := test.NewNullLogger()
	holder.logger = log.NewEntry(nullLog)
	return holder, hook
}

func countStuckWarnings(hook *test.Hook) int {
	n := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "stuck for") {
			n++
		}
	}
	return n
}

func TestPourItemToBucket(t *testing.T) {
	t.Run("stalled_bucket_warns_once", func(t *testing.T) {
		bucketStore := NewBucketStore()
		holder, hook := newTestHolder(t, BucketSpec{
			Name:        "test_stall_warn",
			Description: "test_stall_warn",
			Type:        "trigger",
			Filter:      "true",
		}, make(chan pipeline.Event, 2))

		bucket := NewLeakyFromFactory(&holder)
		bucket.In = make(chan *pipeline.Event)
		bucket.done = make(chan struct{})
		bucket.Mapkey = "stall-key"
		bucket.logger = holder.logger
		_, loaded := bucketStore.LoadOrStore(bucket.Mapkey, bucket)
		require.False(t, loaded)

		evt := pipeline.Event{ExpectMode: pipeline.LIVE, Meta: map[string]string{"source_ip": "192.0.2.1"}, Parsed: map[string]string{"k": "v"}}
		errCh := make(chan error, 1)
		go func() {
			errCh <- PourItemToBucket(t.Context(), bucket, &holder, bucketStore, &evt, nil)
		}()

		time.Sleep(250 * time.Millisecond)
		select {
		case got := <-bucket.In:
			require.NotNil(t, got)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out receiving poured event")
		}

		select {
		case err := <-errCh:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for PourItemToBucket")
		}

		require.Equal(t, 1, countStuckWarnings(hook))
	})

	t.Run("reloads_when_bucket_dies_while_waiting", func(t *testing.T) {
		bucketStore := NewBucketStore()
		ret := make(chan pipeline.Event, 2)
		holder, hook := newTestHolder(t, BucketSpec{
			Name:        "test_reload_on_done",
			Description: "test_reload_on_done",
			Type:        "trigger",
			Filter:      "true",
		}, ret)

		deadBucket := NewLeakyFromFactory(&holder)
		deadBucket.In = make(chan *pipeline.Event)
		deadBucket.done = make(chan struct{})
		deadBucket.Mapkey = "reload-key"
		deadBucket.logger = holder.logger
		_, loaded := bucketStore.LoadOrStore(deadBucket.Mapkey, deadBucket)
		require.False(t, loaded)

		evt := pipeline.Event{ExpectMode: pipeline.LIVE, Meta: map[string]string{"source_ip": "192.0.2.1"}, Parsed: map[string]string{"k": "v"}}
		errCh := make(chan error, 1)
		go func() {
			errCh <- PourItemToBucket(t.Context(), deadBucket, &holder, bucketStore, &evt, nil)
		}()

		time.Sleep(30 * time.Millisecond)
		close(deadBucket.done)

		select {
		case err := <-errCh:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for PourItemToBucket reload")
		}

		liveBucket, ok := bucketStore.Load("reload-key")
		require.True(t, ok)
		require.NotSame(t, deadBucket, liveBucket)

		select {
		case ovflw := <-ret:
			require.Equal(t, pipeline.OVFLW, ovflw.Type)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for overflow from reloaded bucket")
		}

		require.Equal(t, 0, countStuckWarnings(hook))
	})

	t.Run("returns_on_context_cancel", func(t *testing.T) {
		t.Run("direct_pour", func(t *testing.T) {
			bucketStore := NewBucketStore()
			holder, _ := newTestHolder(t, BucketSpec{
				Name:        "test_cancel_direct",
				Description: "test_cancel_direct",
				Type:        "trigger",
				Filter:      "true",
			}, make(chan pipeline.Event, 2))

			stalled := NewLeakyFromFactory(&holder)
			stalled.In = make(chan *pipeline.Event)
			stalled.done = make(chan struct{})
			stalled.Mapkey = "cancel-direct"
			stalled.logger = holder.logger

			ctx, cancel := context.WithCancel(t.Context())
			evt := pipeline.Event{ExpectMode: pipeline.LIVE}
			errCh := make(chan error, 1)
			go func() {
				errCh <- PourItemToBucket(ctx, stalled, &holder, bucketStore, &evt, nil)
			}()

			time.Sleep(30 * time.Millisecond)
			cancel()

			select {
			case err := <-errCh:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(2 * time.Second):
				t.Fatal("PourItemToBucket ignored context cancellation")
			}
		})

		t.Run("order_event_no_deadlock", func(t *testing.T) {
			bucketStore := NewBucketStore()
			holder, _ := newTestHolder(t, BucketSpec{
				Name:        "test_cancel_ordered",
				Description: "test_cancel_ordered",
				Type:        "trigger",
				Filter:      "true",
			}, make(chan pipeline.Event, 2))
			holder.orderEvent = true

			buckey := holder.BucketKey("")
			stalled := NewLeakyFromFactory(&holder)
			stalled.In = make(chan *pipeline.Event)
			stalled.done = make(chan struct{})
			stalled.Mapkey = buckey
			stalled.logger = holder.logger
			_, loaded := bucketStore.LoadOrStore(buckey, stalled)
			require.False(t, loaded)

			ctx, cancel := context.WithCancel(t.Context())
			evt := pipeline.Event{ExpectMode: pipeline.LIVE}
			errCh := make(chan error, 1)
			go func() {
				_, err := PourItemToHolders(ctx, evt, []BucketFactory{holder}, bucketStore, nil)
				errCh <- err
			}()

			time.Sleep(30 * time.Millisecond)
			cancel()

			select {
			case err := <-errCh:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(2 * time.Second):
				t.Fatal("PourItemToHolders deadlocked on orderEvent after cancel")
			}
		})
	})

	t.Run("timemachine_expired_reloads_bucket", func(t *testing.T) {
		bucketStore := NewBucketStore()
		ret := make(chan pipeline.Event, 2)
		holder, hook := newTestHolder(t, BucketSpec{
			Name:        "test_tm_expire",
			Description: "test_tm_expire",
			Type:        "trigger",
			LeakSpeed:   "10s",
			Filter:      "true",
		}, ret)
		holder.leakspeed = 10 * time.Second
		holder.duration = 10 * time.Second

		t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		expired := NewTimeMachine(&holder)
		expired.In = make(chan *pipeline.Event)
		expired.done = make(chan struct{})
		expired.Mapkey = "tm-key"
		expired.First_ts = t0
		expired.Last_ts = t0
		expired.Duration = 10 * time.Second
		expired.mutex = &sync.Mutex{}
		expired.logger = holder.logger
		_, loaded := bucketStore.LoadOrStore(expired.Mapkey, expired)
		require.False(t, loaded)

		mt, err := t0.Add(time.Minute).MarshalText()
		require.NoError(t, err)
		evt := pipeline.Event{
			ExpectMode:    pipeline.TIMEMACHINE,
			MarshaledTime: string(mt),
			Meta:          map[string]string{"source_ip": "192.0.2.1"},
		}

		err = PourItemToBucket(t.Context(), expired, &holder, bucketStore, &evt, nil)
		require.NoError(t, err)

		liveBucket, ok := bucketStore.Load("tm-key")
		require.True(t, ok)
		require.NotSame(t, expired, liveBucket)

		select {
		case ovflw := <-ret:
			require.Equal(t, pipeline.OVFLW, ovflw.Type)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for TIMEMACHINE overflow")
		}

		require.Equal(t, 0, countStuckWarnings(hook))
	})

	t.Run("fast_path_uncontended_no_warning", func(t *testing.T) {
		bucketStore := NewBucketStore()
		ret := make(chan pipeline.Event, 2)
		holder, hook := newTestHolder(t, BucketSpec{
			Name:        "test_fast_path",
			Description: "test_fast_path",
			Type:        "trigger",
			Filter:      "true",
		}, ret)

		evt := pipeline.Event{ExpectMode: pipeline.LIVE, Meta: map[string]string{"source_ip": "192.0.2.1"}, Parsed: map[string]string{"k": "v"}}
		ok, err := PourItemToHolders(t.Context(), evt, []BucketFactory{holder}, bucketStore, nil)
		require.NoError(t, err)
		require.True(t, ok)

		select {
		case ovflw := <-ret:
			require.Equal(t, pipeline.OVFLW, ovflw.Type)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for trigger overflow")
		}

		require.Equal(t, 0, countStuckWarnings(hook))
	})
}
