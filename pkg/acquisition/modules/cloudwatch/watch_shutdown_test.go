package cloudwatchacquisition

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// The group watcher can be inside DescribeLogStreams when the acquisition is killed. When
// the call returns, the stream manager has already stopped: the watcher must not block
// trying to hand it the stream, or the acquisition never stops.
func TestWatchStopsWhenKilledDuringDescribe(t *testing.T) {
	var hold atomic.Bool

	entered := make(chan struct{}, 1)
	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")

		switch op := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(op, ".DescribeLogStreams"):
			if hold.Load() {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-release
			}

			now := time.Now().UnixMilli()
			_, _ = w.Write([]byte(`{"logStreams":[{"logStreamName":"test-stream","lastIngestionTime":` +
				strconv.FormatInt(now, 10) + `}]}`))
		case strings.HasSuffix(op, ".GetLogEvents"):
			_, _ = w.Write([]byte(`{"events":[],"nextForwardToken":"f/0","nextBackwardToken":"b/0"}`))
		default:
			http.Error(w, "unsupported "+op, http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	t.Setenv("AWS_ENDPOINT_FORCE", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	ctx := t.Context()

	// poll_stream_interval is long so the stream tailer only waits on its tomb: the test is
	// about the group watcher alone

	cw := Source{}
	require.NoError(t, cw.Configure(ctx, []byte(`
source: cloudwatch
aws_region: us-east-1
group_name: test-group
stream_name: test-stream
poll_new_stream_interval: 1s
poll_stream_interval: 1h
labels:
  type: test
`), logrus.New().WithField("test", t.Name()), metrics.AcquisitionMetricsLevelNone))

	out := make(chan pipeline.Event)
	acq := tomb.Tomb{}
	acq.Go(func() error { return cw.StreamingAcquisition(ctx, out, &acq) })

	// first tick hands the stream over normally, the next one is held in DescribeLogStreams
	time.Sleep(1500 * time.Millisecond)
	hold.Store(true)

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		require.Fail(t, "DescribeLogStreams was not called again")
	}

	acq.Kill(nil)
	time.Sleep(500 * time.Millisecond) // let the stream manager stop
	close(release)

	select {
	case <-acq.Dead():
	case <-time.After(3 * time.Second):
		require.Fail(t, "acquisition did not stop")
	}
}
