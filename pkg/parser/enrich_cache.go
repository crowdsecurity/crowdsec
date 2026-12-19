package parser

import (
	"time"

	"github.com/bluele/gcache"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

const (
	// enricherCacheSize is the number of (method, value) results kept in the LRU.
	enricherCacheSize = 1024
	// enricherCacheTTL bounds how long a result can be stale, for example
	// after a GeoIP database update.
	enricherCacheTTL = 60 * time.Second
)

// enrichResult is what the cache stores. Failures are cached too, so that
// repeated bad input doesn't reach the enricher again.
type enrichResult struct {
	value map[string]string
	err   error
}

func newEnricherCache() gcache.Cache {
	return gcache.New(enricherCacheSize).LRU().Expiration(enricherCacheTTL).Build()
}

// Enrich runs the named enricher. When the enricher is cacheable and a cache
// is configured, the result is reused for the same (method, value) pair.
func (ctx EnricherCtx) Enrich(method, value string, event *pipeline.Event, logger *log.Entry) (map[string]string, error) {
	enricher, ok := ctx.Registered[method]
	if !ok {
		return nil, nil
	}

	if ctx.Cache == nil || !enricher.Cacheable {
		return enricher.EnrichFunc(value, event, logger)
	}

	// The key is not hashed: values are short (an IP or a hostname), and a
	// collision would silently return another input's enrichment.
	key := method + "\x00" + value

	if cached, err := ctx.Cache.Get(key); err == nil {
		res := cached.(enrichResult)
		return res.value, res.err
	}

	ret, err := enricher.EnrichFunc(value, event, logger)

	if cacheErr := ctx.Cache.SetWithExpire(key, enrichResult{value: ret, err: err}, enricherCacheTTL); cacheErr != nil {
		logger.Debugf("failed to cache %s result: %s", method, cacheErr)
	}

	return ret, err
}
