package loki_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tomb "gopkg.in/tomb.v2"

	"github.com/crowdsecurity/go-cs-lib/cstest"

	"github.com/crowdsecurity/crowdsec/pkg/acquisition/modules/loki"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func TestConfigureDSN(t *testing.T) {
	log.Infof("Test 'TestConfigureDSN'")

	ctx := t.Context()

	tests := []struct {
		name         string
		dsn          string
		expectedErr  string
		since        time.Time
		password     string
		scheme       string
		waitForReady time.Duration
		delayFor     time.Duration
		noReadyCheck bool
	}{
		{
			name:        "Wrong scheme",
			dsn:         "wrong://",
			expectedErr: "invalid DSN wrong:// for loki source, must start with loki://",
		},
		{
			name:        "Correct DSN",
			dsn:         `loki://localhost:3100/?query={server="demo"}`,
			expectedErr: "",
		},
		{
			name:        "Empty host",
			dsn:         "loki://",
			expectedErr: "empty loki host",
		},
		{
			name:        "Invalid DSN",
			dsn:         "loki",
			expectedErr: "invalid DSN loki for loki source, must start with loki://",
		},
		{
			name:        "Invalid Delay",
			dsn:         `loki://localhost:3100/?query={server="demo"}&delay_for=10s`,
			expectedErr: "delay_for should be a value between 1s and 5s",
		},
		{
			name:  "Bad since param",
			dsn:   `loki://127.0.0.1:3100/?since=3h&query={server="demo"}`,
			since: time.Now().Add(-3 * time.Hour),
		},
		{
			name:     "Basic Auth",
			dsn:      `loki://login:password@localhost:3102/?query={server="demo"}`,
			password: "password",
		},
		{
			name:         "Correct DSN",
			dsn:          `loki://localhost:3100/?query={server="demo"}&wait_for_ready=5s&delay_for=1s&no_ready_check=true`,
			expectedErr:  "",
			waitForReady: 5 * time.Second,
			delayFor:     1 * time.Second,
			noReadyCheck: true,
		},
		{
			name:   "SSL DSN",
			dsn:    `loki://localhost:3100/?ssl=true`,
			scheme: "https",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			subLogger := log.WithFields(log.Fields{
				"type": loki.ModuleName,
				"name": test.name,
			})

			t.Logf("Test : %s", test.name)

			lokiSource := &loki.Source{}
			err := lokiSource.ConfigureByDSN(ctx, test.dsn, map[string]string{"type": "testtype"}, subLogger, "")
			cstest.AssertErrorContains(t, err, test.expectedErr)

			noDuration, _ := time.ParseDuration("0s")
			if lokiSource.Config.Since != noDuration && lokiSource.Config.Since.Round(time.Second) != time.Since(test.since).Round(time.Second) {
				t.Fatalf("Invalid since %v", lokiSource.Config.Since)
			}

			if test.password != "" {
				p := lokiSource.Config.Auth.Password
				if test.password != p {
					t.Fatalf("Password mismatch : %s != %s", test.password, p)
				}
			}

			if test.scheme != "" {
				url, _ := url.Parse(lokiSource.Config.URL)
				if test.scheme != url.Scheme {
					t.Fatalf("Schema mismatch : %s != %s", test.scheme, url.Scheme)
				}
			}

			if test.waitForReady != 0 {
				if lokiSource.Config.WaitForReady != test.waitForReady {
					t.Fatalf("Wrong WaitForReady %v != %v", lokiSource.Config.WaitForReady, test.waitForReady)
				}
			}

			if test.delayFor != 0 {
				if lokiSource.Config.DelayFor != test.delayFor {
					t.Fatalf("Wrong DelayFor %v != %v", lokiSource.Config.DelayFor, test.delayFor)
				}
			}

			assert.Equal(t, test.noReadyCheck, lokiSource.Config.NoReadyCheck)
		})
	}
}

func feedLoki(ctx context.Context, logger *log.Entry, n int, title string) error {
	streams := LogStreams{
		Streams: []LogStream{
			{
				Stream: map[string]string{
					"server": "demo",
					"domain": "cw.example.com",
					"key":    title,
				},
				Values: make([]LogValue, n),
			},
		},
	}
	for i := range n {
		streams.Streams[0].Values[i] = LogValue{
			Time: time.Now(),
			Line: fmt.Sprintf("Log line #%d %v", i, title),
		}
	}

	buff, err := json.Marshal(streams)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:3100/loki/api/v1/push", bytes.NewBuffer(buff))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Scope-Orgid", "1234")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(resp.Body)
		logger.Error(string(b))

		return fmt.Errorf("Bad post status %d", resp.StatusCode)
	}

	logger.Info(n, " Events sent")

	return nil
}

func TestOneShotAcquisition(t *testing.T) {
	cstest.SetAWSTestEnv(t)

	ctx := t.Context()

	log.SetOutput(os.Stdout)
	log.SetLevel(log.InfoLevel)
	log.Info("Test 'TestStreamingAcquisition'")

	title := time.Now().String() // Loki will be messy, with a lot of stuff, lets use a unique key
	tests := []struct {
		config string
	}{
		{
			config: fmt.Sprintf(`
mode: cat
source: loki
url: http://127.0.0.1:3100
query: '{server="demo",key="%s"}'
headers:
 x-scope-orgid: "1234"
since: 1h
`, title),
		},
	}

	for _, ts := range tests {
		t.Run(ts.config, func(t *testing.T) {
			logger := log.New()
			subLogger := logger.WithField("type", loki.ModuleName)
			lokiSource := loki.Source{}

			if err := lokiSource.Configure(ctx, []byte(ts.config), subLogger, metrics.AcquisitionMetricsLevelNone); err != nil {
				t.Fatalf("Unexpected error : %s", err)
			}

			if err := feedLoki(ctx, subLogger, 20, title); err != nil {
				t.Fatalf("Unexpected error : %s", err)
			}

			out := make(chan pipeline.Event)
			read := 0

			go func() {
				for {
					<-out

					read++
				}
			}()

			lokiTomb := tomb.Tomb{}

			if err := lokiSource.OneShotAcquisition(ctx, out, &lokiTomb); err != nil {
				t.Fatalf("Unexpected error : %s", err)
			}

			assert.Equal(t, 20, read)
		})
	}
}

func TestStreamingAcquisition(t *testing.T) {
	cstest.SetAWSTestEnv(t)

	ctx := t.Context()

	log.SetOutput(os.Stdout)
	log.SetLevel(log.InfoLevel)
	log.Info("Test 'TestStreamingAcquisition'")

	title := time.Now().String()
	tests := []struct {
		name          string
		config        string
		expectedErr   string
		streamErr     string
		expectedLines int
	}{
		{
			name: "Bad port",
			config: `mode: tail
source: loki
url: "http://127.0.0.1:3101"
headers:
  x-scope-orgid: "1234"
query: >
  {server="demo"}`, // No Loki server here
			expectedErr:   "",
			streamErr:     `loki is not ready: context deadline exceeded`,
			expectedLines: 0,
		},
		{
			name: "ok",
			config: `mode: tail
source: loki
url: "http://127.0.0.1:3100"
headers:
  x-scope-orgid: "1234"
query: >
  {server="demo"}`,
			expectedErr:   "",
			streamErr:     "",
			expectedLines: 20,
		},
	}

	for _, ts := range tests {
		t.Run(ts.name, func(t *testing.T) {
			logger := log.New()
			subLogger := logger.WithFields(log.Fields{
				"type": loki.ModuleName,
				"name": ts.name,
			})

			out := make(chan pipeline.Event)
			lokiTomb := tomb.Tomb{}
			lokiSource := loki.Source{}

			err := lokiSource.Configure(ctx, []byte(ts.config), subLogger, metrics.AcquisitionMetricsLevelNone)
			if err != nil {
				t.Fatalf("Unexpected error : %s", err)
			}

			err = lokiSource.StreamingAcquisition(ctx, out, &lokiTomb)
			cstest.AssertErrorContains(t, err, ts.streamErr)

			if ts.streamErr != "" {
				return
			}

			time.Sleep(time.Second * 2) // We need to give time to start reading from the WS

			readTomb := tomb.Tomb{}
			readCtx, cancel := context.WithTimeout(ctx, time.Second*10)
			count := 0

			readTomb.Go(func() error {
				defer cancel()

				for {
					select {
					case <-readCtx.Done():
						return readCtx.Err()
					case evt := <-out:
						count++

						if !strings.HasSuffix(evt.Line.Raw, title) {
							return fmt.Errorf("Incorrect suffix : %s", evt.Line.Raw)
						}

						if count == ts.expectedLines {
							return nil
						}
					}
				}
			})

			err = feedLoki(ctx, subLogger, ts.expectedLines, title)
			if err != nil {
				t.Fatalf("Unexpected error : %s", err)
			}

			err = readTomb.Wait()

			cancel()

			if err != nil {
				t.Fatalf("Unexpected error : %s", err)
			}

			assert.Equal(t, ts.expectedLines, count)
		})
	}
}

func TestStopStreaming(t *testing.T) {
	cstest.SetAWSTestEnv(t)

	ctx := t.Context()

	config := `
mode: tail
source: loki
url: http://127.0.0.1:3100
headers:
  x-scope-orgid: "1234"
query: >
  {server="demo"}
`
	logger := log.New()
	subLogger := logger.WithField("type", loki.ModuleName)
	title := time.Now().String()
	lokiSource := loki.Source{}

	err := lokiSource.Configure(ctx, []byte(config), subLogger, metrics.AcquisitionMetricsLevelNone)
	if err != nil {
		t.Fatalf("Unexpected error : %s", err)
	}

	out := make(chan pipeline.Event)

	lokiTomb := &tomb.Tomb{}

	err = lokiSource.StreamingAcquisition(ctx, out, lokiTomb)
	if err != nil {
		t.Fatalf("Unexpected error : %s", err)
	}

	time.Sleep(time.Second * 2)

	err = feedLoki(ctx, subLogger, 1, title)
	if err != nil {
		t.Fatalf("Unexpected error : %s", err)
	}

	lokiTomb.Kill(nil)

	err = lokiTomb.Wait()
	if err != nil {
		t.Fatalf("Unexpected error : %s", err)
	}
}

type LogStreams struct {
	Streams []LogStream `json:"streams"`
}

type LogStream struct {
	Stream map[string]string `json:"stream"`
	Values []LogValue        `json:"values"`
}

type LogValue struct {
	Time time.Time
	Line string
}

func (l *LogValue) MarshalJSON() ([]byte, error) {
	line, err := json.Marshal(l.Line)
	if err != nil {
		return nil, err
	}

	return []byte(fmt.Sprintf(`["%d",%s]`, l.Time.UnixNano(), string(line))), nil
}

func TestAcquisitionStripsTrailingNewline(t *testing.T) {
	// Loki entries may keep a trailing line terminator (e.g. via Grafana Alloy's
	// loki.source.kubernetes); the datasource must strip at most one trailing \n or \r\n.
	tests := []struct {
		name string
		line string
		want string
	}{
		{
			name: "no trailing newline",
			line: "line 1",
			want: "line 1",
		},
		{
			name: "trailing LF",
			line: "line 1\n",
			want: "line 1",
		},
		{
			name: "trailing CRLF",
			line: "line 1\r\n",
			want: "line 1",
		},
		{
			name: "multiple trailing LFs drops only one",
			line: "line 1\n\n",
			want: "line 1\n",
		},
		{
			name: "internal newline and trailing space preserved",
			line: "line 1\nline 2 \n",
			want: "line 1\nline 2 ",
		},
	}

	ts := time.Now().Add(-time.Second)

	newServer := func(t *testing.T, line string) *httptest.Server {
		t.Helper()

		var served atomic.Bool

		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/loki/api/v1/query_range" {
				http.NotFound(w, r)
				return
			}

			var result []LogStream
			if served.CompareAndSwap(false, true) {
				result = []LogStream{
					{
						Stream: map[string]string{"job": "traefik"},
						Values: []LogValue{{Time: ts, Line: line}},
					},
				}
			}

			resp := struct {
				Status string `json:"status"`
				Data   struct {
					ResultType string      `json:"resultType"`
					Result     []LogStream `json:"result"`
				} `json:"data"`
			}{
				Status: "success",
			}
			resp.Data.ResultType = "streams"
			resp.Data.Result = result

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
	}

	for _, tc := range tests {
		t.Run("oneshot/"+tc.name, func(t *testing.T) {
			ctx := t.Context()
			srv := newServer(t, tc.line)
			defer srv.Close()

			cfg := fmt.Sprintf("mode: cat\nsource: loki\nurl: %s\nquery: '{job=\"traefik\"}'\nno_ready_check: true\nsince: 1h\n", srv.URL)
			lokiSource := loki.Source{}
			err := lokiSource.Configure(ctx, []byte(cfg), log.New().WithField("type", loki.ModuleName), metrics.AcquisitionMetricsLevelNone)
			require.NoError(t, err)

			out := make(chan pipeline.Event, 10)
			lokiTomb := tomb.Tomb{}

			err = lokiSource.OneShotAcquisition(ctx, out, &lokiTomb)
			require.NoError(t, err)

			require.Len(t, out, 1)
			evt := <-out
			require.Equal(t, tc.want, evt.Line.Raw)
		})

		t.Run("streaming/"+tc.name, func(t *testing.T) {
			ctx := t.Context()
			srv := newServer(t, tc.line)
			defer srv.Close()

			cfg := fmt.Sprintf("mode: tail\nsource: loki\nurl: %s\nquery: '{job=\"traefik\"}'\nno_ready_check: true\n", srv.URL)
			lokiSource := loki.Source{}
			err := lokiSource.Configure(ctx, []byte(cfg), log.New().WithField("type", loki.ModuleName), metrics.AcquisitionMetricsLevelNone)
			require.NoError(t, err)

			out := make(chan pipeline.Event, 10)
			lokiTomb := tomb.Tomb{}

			err = lokiSource.StreamingAcquisition(ctx, out, &lokiTomb)
			require.NoError(t, err)

			var evt pipeline.Event
			select {
			case evt = <-out:
			case <-time.After(5 * time.Second):
				lokiTomb.Kill(nil)
				t.Fatal("timed out waiting for event from StreamingAcquisition")
			}

			lokiTomb.Kill(nil)
			if err := lokiTomb.Wait(); err != nil {
				require.ErrorIs(t, err, context.Canceled)
			}
			require.Equal(t, tc.want, evt.Line.Raw)
		})
	}
}
