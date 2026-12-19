package parser

import (
	"errors"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/fflag"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func newCountingEnricher(calls *int, cacheable bool, ret map[string]string, err error) *Enricher {
	return &Enricher{
		Name:      "counting",
		Cacheable: cacheable,
		EnrichFunc: func(_ string, _ *pipeline.Event, _ *log.Entry) (map[string]string, error) {
			(*calls)++
			return ret, err
		},
	}
}

func TestEnricherCache(t *testing.T) {
	logger := log.NewEntry(log.New())

	tests := []struct {
		name      string
		cacheable bool
		cache     bool
		values    []string
		wantCalls int
	}{
		{
			name:      "repeated value is served from the cache",
			cacheable: true,
			cache:     true,
			values:    []string{"1.2.3.4", "1.2.3.4"},
			wantCalls: 1,
		},
		{
			name:      "distinct values are cached separately",
			cacheable: true,
			cache:     true,
			values:    []string{"1.2.3.4", "5.6.7.8", "1.2.3.4"},
			wantCalls: 2,
		},
		{
			name:      "no cache configured",
			cacheable: true,
			values:    []string{"1.2.3.4", "1.2.3.4"},
			wantCalls: 2,
		},
		{
			name:      "enricher is not cacheable",
			cache:     true,
			values:    []string{"1.2.3.4", "1.2.3.4"},
			wantCalls: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			ectx := EnricherCtx{
				Registered: map[string]*Enricher{
					"counting": newCountingEnricher(&calls, tc.cacheable, map[string]string{"result": "ok"}, nil),
				},
			}
			if tc.cache {
				ectx.Cache = newEnricherCache()
			}

			for _, value := range tc.values {
				ret, err := ectx.Enrich("counting", value, nil, logger)
				require.NoError(t, err)
				require.Equal(t, map[string]string{"result": "ok"}, ret)
			}

			assert.Equal(t, tc.wantCalls, calls)
		})
	}
}

func TestEnricherCacheKeyIncludesMethod(t *testing.T) {
	logger := log.NewEntry(log.New())
	callsA, callsB := 0, 0

	ectx := EnricherCtx{
		Cache: newEnricherCache(),
		Registered: map[string]*Enricher{
			"a": newCountingEnricher(&callsA, true, map[string]string{"from": "a"}, nil),
			"b": newCountingEnricher(&callsB, true, map[string]string{"from": "b"}, nil),
		},
	}

	ret, err := ectx.Enrich("a", "same-value", nil, logger)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"from": "a"}, ret)

	ret, err = ectx.Enrich("b", "same-value", nil, logger)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"from": "b"}, ret)

	assert.Equal(t, 1, callsA)
	assert.Equal(t, 1, callsB)
}

func TestEnricherCacheStoresEmptyAndFailedResults(t *testing.T) {
	logger := log.NewEntry(log.New())
	wantErr := errors.New("boom")
	calls := 0

	ectx := EnricherCtx{
		Cache: newEnricherCache(),
		Registered: map[string]*Enricher{
			"empty":   newCountingEnricher(&calls, true, nil, nil),
			"failing": newCountingEnricher(&calls, true, nil, wantErr),
		},
	}

	for range 2 {
		ret, err := ectx.Enrich("empty", "x", nil, logger)
		require.NoError(t, err)
		assert.Nil(t, ret)

		_, err = ectx.Enrich("failing", "x", nil, logger)
		require.ErrorIs(t, err, wantErr)
	}

	assert.Equal(t, 2, calls)
}

// Event-dependent enrichers must never be cached: the same input can produce
// different results for different events.
func TestEventDependentEnrichersAreNotCached(t *testing.T) {
	logger := log.NewEntry(log.New())

	ectx, err := Loadplugin()
	require.NoError(t, err)
	ectx.Cache = newEnricherCache()

	t.Run("ParseDate updates each event time", func(t *testing.T) {
		const date = "2024-11-26T20:13:32Z"

		evt1 := &pipeline.Event{ExpectMode: pipeline.TIMEMACHINE}
		evt2 := &pipeline.Event{ExpectMode: pipeline.TIMEMACHINE}

		_, err := ectx.Enrich("ParseDate", date, evt1, logger)
		require.NoError(t, err)
		_, err = ectx.Enrich("ParseDate", date, evt2, logger)
		require.NoError(t, err)

		assert.False(t, evt1.Time.IsZero())
		assert.False(t, evt2.Time.IsZero(), "a cached ParseDate would not update the second event")
	})

	t.Run("UnmarshalJSON parses each event line", func(t *testing.T) {
		evt1 := &pipeline.Event{Line: pipeline.Line{Raw: `{"a": "one"}`}}
		evt2 := &pipeline.Event{Line: pipeline.Line{Raw: `{"a": "two"}`}}

		_, err := ectx.Enrich("UnmarshalJSON", "ignored", evt1, logger)
		require.NoError(t, err)
		_, err = ectx.Enrich("UnmarshalJSON", "ignored", evt2, logger)
		require.NoError(t, err)

		assert.Equal(t, "one", evt1.Unmarshaled["a"])
		assert.Equal(t, "two", evt2.Unmarshaled["a"], "a cached UnmarshalJSON would not parse the second event")
	})
}

func TestLoadpluginEnricherCache(t *testing.T) {
	t.Cleanup(func() {
		_ = fflag.EnricherCache.Set(false)
	})

	require.NoError(t, fflag.EnricherCache.Set(false))
	ectx, err := Loadplugin()
	require.NoError(t, err)
	require.Nil(t, ectx.Cache)

	require.NoError(t, fflag.EnricherCache.Set(true))
	ectx, err = Loadplugin()
	require.NoError(t, err)
	require.NotNil(t, ectx.Cache)
}
