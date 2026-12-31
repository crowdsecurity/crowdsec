package leakybucket

import (
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// The compiled expression is cached and shared between scenarios, the debug flag must not be.
func TestCancelOnDebug(t *testing.T) {
	tests := []struct {
		name string
		expr string // unique per case, the cache is global
		// debug flag of the scenario behind each bucket, in creation order
		buckets []bool
	}{
		{"two buckets of a debug scenario", "evt.Meta.path == '/a'", []bool{true, true}},
		{"expression cached by a non-debug scenario", "evt.Meta.path == '/b'", []bool{false, true, true}},
		{"expression cached by a debug scenario", "evt.Meta.path == '/c'", []bool{true, false}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := make([]bool, 0, len(tc.buckets))

			for _, debug := range tc.buckets {
				logger, hook := logtest.NewNullLogger()
				logger.SetLevel(log.DebugLevel)

				f := &BucketFactory{Spec: BucketSpec{CancelOnFilter: tc.expr, Debug: debug}}
				p := &CancelProcessor{}
				require.NoError(t, p.OnBucketInit(f))

				evt := pipeline.Event{Meta: map[string]string{"path": "/"}}
				require.NotNil(t, p.OnBucketPour(f, evt, &Leaky{logger: log.NewEntry(logger)}))

				traced := false
				for _, entry := range hook.AllEntries() {
					traced = traced || strings.HasPrefix(entry.Message, "dbg(result=")
				}

				got = append(got, traced)
			}

			require.Equal(t, tc.buckets, got)
		})
	}
}
