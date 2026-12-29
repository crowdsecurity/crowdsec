package leakybucket

import (
	"fmt"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// Every bucket of a scenario overflows through the factory's one processor, each in its own goroutine.
func TestBlackholeConcurrentOverflows(t *testing.T) {
	const buckets = 200

	f := &BucketFactory{Spec: BucketSpec{Blackhole: "1m"}}
	p, err := NewBlackholeProcessor(f)
	require.NoError(t, err)

	now := time.Now()

	// overflowAll makes all the buckets overflow at once, and returns how many were let through.
	overflowAll := func() int {
		passed := make([]bool, buckets)
		start := make(chan struct{})

		var wg sync.WaitGroup

		for i := range buckets {
			wg.Go(func() {
				l := &Leaky{Mapkey: fmt.Sprintf("bucket-%d", i), Ovflw_ts: now, logger: log.NewEntry(log.New())}

				<-start

				_, queue := p.OnBucketOverflow(f, l, pipeline.RuntimeAlert{}, pipeline.NewQueue(1))
				passed[i] = queue != nil
			})
		}

		close(start)
		wg.Wait()

		count := 0

		for _, ok := range passed {
			if ok {
				count++
			}
		}

		return count
	}

	require.Equal(t, buckets, overflowAll(), "the first overflow of each bucket goes through")
	require.Zero(t, overflowAll(), "the second is blackholed: no key was lost")
}
