package parser

import (
	"github.com/bluele/gcache"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/fflag"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

/* should be part of a package shared with enrich/geoip.go */
type (
	EnrichFunc func(string, *pipeline.Event, *log.Entry) (map[string]string, error)
	InitFunc   func(map[string]string) (interface{}, error)
)

type EnricherCtx struct {
	Registered map[string]*Enricher
	// Cache holds results by (method, value). Nil when the cache is disabled.
	Cache gcache.Cache
}

type Enricher struct {
	Name       string
	EnrichFunc EnrichFunc
	// Cacheable is set for enrichers that only depend on the input value
	// and return a map they don't modify afterwards: the result can be
	// shared between events.
	Cacheable bool
}

/* mimic plugin loading */
func Loadplugin() (EnricherCtx, error) {
	enricherCtx := EnricherCtx{}
	enricherCtx.Registered = make(map[string]*Enricher)

	if fflag.EnricherCache.IsEnabled() {
		log.Info("Enricher cache enabled")
		enricherCtx.Cache = newEnricherCache()
	}

	EnrichersList := []*Enricher{
		{
			Name:       "GeoIpCity",
			EnrichFunc: GeoIpCity,
			Cacheable:  true,
		},
		{
			Name:       "GeoIpASN",
			EnrichFunc: GeoIpASN,
			Cacheable:  true,
		},
		{
			Name:       "IpToRange",
			EnrichFunc: IpToRange,
			Cacheable:  true,
		},
		{
			Name:       "reverse_dns",
			EnrichFunc: reverse_dns,
			Cacheable:  true,
		},
		{
			// depends on the event (StrTimeFormat, ExpectMode) and updates
			// its time: never share the result between events.
			Name:       "ParseDate",
			EnrichFunc: ParseDate,
		},
		{
			// parses the raw line and updates the event: not value-based.
			Name:       "UnmarshalJSON",
			EnrichFunc: unmarshalJSON,
		},
	}

	for _, enricher := range EnrichersList {
		log.Infof("Successfully registered enricher '%s'", enricher.Name)
		enricherCtx.Registered[enricher.Name] = enricher
	}

	return enricherCtx, nil
}
