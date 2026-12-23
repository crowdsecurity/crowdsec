package httpacquisition

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

func newTestSource(t testing.TB, level metrics.AcquisitionMetricsLevel) *Source {
	t.Helper()

	logger := log.New()
	logger.SetLevel(log.InfoLevel)

	s := &Source{metricsLevel: level, logger: log.NewEntry(logger)}
	s.Config.Labels = map[string]string{"type": "test"}
	s.Config.SetDefaults()

	return s
}

func gzipBytes(t testing.TB, b []byte) []byte {
	t.Helper()

	var buf bytes.Buffer

	gz := gzip.NewWriter(&buf)
	_, err := gz.Write(b)
	require.NoError(t, err)
	require.NoError(t, gz.Close())

	return buf.Bytes()
}

// postBody runs one request through processRequest and returns the status and the raw events.
func postBody(t testing.TB, s *Source, body []byte, gzipped bool) (int, []string) {
	t.Helper()

	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	r.RemoteAddr = "10.0.0.1:1234"

	if gzipped {
		r.Header.Set("Content-Encoding", "gzip")
	}

	w := httptest.NewRecorder()
	out := make(chan pipeline.Event, 16)

	_ = s.processRequest(w, r, &s.Config, out)
	close(out)

	var got []string
	for evt := range out {
		got = append(got, evt.Line.Raw)
	}

	return w.Code, got
}

func TestProcessRequestBody(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantEvents []string
	}{
		{
			name:       "duplicate names are forwarded verbatim",
			body:       `{"a":1,"a":2}`,
			wantStatus: http.StatusOK,
			wantEvents: []string{`{"a":1,"a":2}`},
		},
		{
			name:       "invalid utf-8 is forwarded verbatim",
			body:       "{\"a\":\"\xff\xfe\"}",
			wantStatus: http.StatusOK,
			wantEvents: []string{"{\"a\":\"\xff\xfe\"}"},
		},
		{
			name:       "concatenated values with surrounding whitespace",
			body:       " {\"a\":1}{\"b\":2}\n\t[1, 2]\r\n\"s\" 3\n",
			wantStatus: http.StatusOK,
			wantEvents: []string{`{"a":1}`, `{"b":2}`, `[1, 2]`, `"s"`, `3`},
		},
		{
			name:       "empty body",
			body:       "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "syntax error after a valid value",
			body:       `{"a":1} {"b":`,
			wantStatus: http.StatusBadRequest,
			wantEvents: []string{`{"a":1}`},
		},
	}

	for _, tc := range tests {
		for _, gzipped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/gzip=%v", tc.name, gzipped), func(t *testing.T) {
				s := newTestSource(t, metrics.AcquisitionMetricsLevelNone)

				body := []byte(tc.body)
				if gzipped {
					body = gzipBytes(t, body)
				}

				status, events := postBody(t, s, body, gzipped)
				require.Equal(t, tc.wantStatus, status)
				require.Equal(t, tc.wantEvents, events)
			})
		}
	}
}

// Gzip readers are pooled: a reader whose Reset failed, or that hit a corrupt stream,
// must still decode the next request correctly.
func TestProcessRequestGzipReaderReuse(t *testing.T) {
	s := newTestSource(t, metrics.AcquisitionMetricsLevelNone)

	valid := gzipBytes(t, []byte(`{"n":1}`))
	truncated := gzipBytes(t, []byte(`{"n":2}`+string(bytes.Repeat([]byte(" "), 4096))+`{"n":3}`))
	truncated = truncated[:len(truncated)-8]

	steps := []struct {
		name       string
		body       []byte
		wantStatus int
		wantEvents []string
	}{
		{"valid", valid, http.StatusOK, []string{`{"n":1}`}},
		{"not gzip", []byte(`{"n":9}`), http.StatusBadRequest, nil},
		{"valid after bad header", gzipBytes(t, []byte(`{"n":4}`)), http.StatusOK, []string{`{"n":4}`}},
		{"truncated trailer", truncated, http.StatusBadRequest, []string{`{"n":2}`, `{"n":3}`}},
		{"valid after truncated trailer", gzipBytes(t, []byte(`{"n":5} {"n":6}`)), http.StatusOK, []string{`{"n":5}`, `{"n":6}`}},
	}

	for _, step := range steps {
		status, events := postBody(t, s, step.body, true)
		require.Equal(t, step.wantStatus, status, step.name)
		require.Equal(t, step.wantEvents, events, step.name)
	}
}

func BenchmarkProcessRequest(b *testing.B) {
	var ndjson bytes.Buffer
	for i := range 1000 {
		fmt.Fprintf(&ndjson, `{"remote_addr":"1.2.3.%d","method":"GET","uri":"/index.php?id=%d","status":200}`+"\n", i%255, i)
	}

	single := []byte(`{"remote_addr":"1.2.3.4","method":"GET","uri":"/","status":200}`)

	cases := []struct {
		name    string
		body    []byte
		gzipped bool
	}{
		{"1000 lines", ndjson.Bytes(), false},
		{"1 line gzip", gzipBytes(b, single), true},
	}

	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			s := newTestSource(b, metrics.AcquisitionMetricsLevelFull)
			out := make(chan pipeline.Event, 4096)

			go func() {
				for range out {
				}
			}()

			b.ReportAllocs()
			b.SetBytes(int64(len(c.body)))

			for b.Loop() {
				r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(c.body))
				r.RemoteAddr = "10.0.0.1:1234"

				if c.gzipped {
					r.Header.Set("Content-Encoding", "gzip")
				}

				if err := s.processRequest(httptest.NewRecorder(), r, &s.Config, out); err != nil {
					b.Fatal(err)
				}
			}

			close(out)
		})
	}
}
