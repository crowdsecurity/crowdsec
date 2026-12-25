package leakybucket

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// Buckets of a scenario share one BlackholeProcessor and overflow from their own
// goroutine: each key must get exactly one overflow through per blackhole period.
func TestBlackholeConcurrentOverflows(t *testing.T) {
	const (
		keys            = 50
		overflowsPerKey = 10
	)

	p, err := NewBlackholeProcessor(&BucketFactory{Spec: BucketSpec{Blackhole: "1m"}})
	require.NoError(t, err)

	start := time.Now().UTC()

	rounds := []struct {
		name   string
		ts     time.Time
		passed int32
	}{
		{name: "first overflow passes", ts: start, passed: 1},
		{name: "still blackholed", ts: start.Add(30 * time.Second), passed: 0},
		{name: "blackhole expired", ts: start.Add(61 * time.Second), passed: 1},
	}

	for _, round := range rounds {
		t.Run(round.name, func(t *testing.T) {
			var (
				wg     sync.WaitGroup
				passed [keys]atomic.Int32
			)

			begin := make(chan struct{})

			for i := range keys * overflowsPerKey {
				key := i % keys

				wg.Go(func() {
					leaky := &Leaky{
						Mapkey:   fmt.Sprintf("key-%d", key),
						Ovflw_ts: round.ts,
						logger:   log.NewEntry(log.StandardLogger()),
					}

					<-begin

					_, queue := p.OnBucketOverflow(nil, leaky, pipeline.RuntimeAlert{}, pipeline.NewQueue(1))
					if queue != nil {
						passed[key].Add(1)
					}
				})
			}

			close(begin)
			wg.Wait()

			for key := range passed {
				require.Equal(t, round.passed, passed[key].Load(), "key-%d", key)
			}
		})
	}
}
