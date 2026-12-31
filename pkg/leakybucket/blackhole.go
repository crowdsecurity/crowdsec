package leakybucket

import (
	"fmt"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

type hiddenKey struct {
	expiration time.Time
	key        string
}

type BlackholeProcessor struct {
	duration time.Duration
	// The processor is shared by all the buckets of a scenario, which overflow concurrently.
	mu         sync.Mutex // protects hiddenKeys
	hiddenKeys []hiddenKey
	DumbProcessor
}

func NewBlackholeProcessor(f *BucketFactory) (*BlackholeProcessor, error) {
	duration, err := time.ParseDuration(f.Spec.Blackhole)
	if err != nil {
		return nil, fmt.Errorf("blackhole duration not valid '%s'", f.Spec.Blackhole)
	}
	return &BlackholeProcessor{
		duration:      duration,
		hiddenKeys:    []hiddenKey{},
		DumbProcessor: DumbProcessor{},
	}, nil
}

func (p *BlackholeProcessor) OnBucketOverflow(
	_ *BucketFactory,
	leaky *Leaky,
	alert pipeline.RuntimeAlert,
	queue *pipeline.Queue,
) (pipeline.RuntimeAlert, *pipeline.Queue) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var blackholed = false
	var tmp []hiddenKey
	// search if we are blackholed and refresh the slice
	for _, element := range p.hiddenKeys {
		if element.key == leaky.Mapkey {
			if element.expiration.After(leaky.Ovflw_ts) {
				leaky.logger.Debugf("Overflow discarded, still blackholed for %s", element.expiration.Sub(leaky.Ovflw_ts))
				blackholed = true
			}
		}

		if element.expiration.After(leaky.Ovflw_ts) {
			tmp = append(tmp, element)
		} else {
			leaky.logger.Debugf("%s left blackhole %s ago", element.key, leaky.Ovflw_ts.Sub(element.expiration))
		}
	}
	p.hiddenKeys = tmp

	if blackholed {
		leaky.logger.Tracef("Event is blackholed (%s)", leaky.First_ts)
		return pipeline.RuntimeAlert{
			Mapkey: leaky.Mapkey,
		}, nil
	}
	p.hiddenKeys = append(p.hiddenKeys, hiddenKey{key: leaky.Mapkey, expiration: leaky.Ovflw_ts.Add(p.duration)})
	leaky.logger.Debugf("Adding overflow to blackhole (%s)", leaky.First_ts)
	return alert, queue
}
