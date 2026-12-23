package appsecacquisition

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

const (
	csaTestKey  = "test-key"
	csaTestIdle = 300 * time.Millisecond
)

// csaTestEngine is a configured datasource serving on a TCP and a unix socket.
type csaTestEngine struct {
	tcp    string
	unix   string
	events chan pipeline.Event
}

func newCSATestEngine(t *testing.T, path string, appsecConfig string) *csaTestEngine {
	t.Helper()

	lapi := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != csaTestKey {
			rw.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(lapi.Close)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("name: test\n"+appsecConfig), 0o600))

	logger := log.New()
	logger.SetOutput(io.Discard)

	w := &Source{}
	w.SetHub(hubWithConfigs(t, nil, nil))
	w.SetClientConfig(&csconfig.LocalApiClientCfg{Credentials: &csconfig.ApiCredentialsCfg{URL: lapi.URL + "/"}})

	// The name is the metrics label: keep it unique so tests don't share counters.
	config := fmt.Sprintf("source: appsec\nname: %q\npath: %s\nappsec_config_path: %s\nbody_read_timeout: %s\nauth_timeout: 5s\n",
		t.Name(), path, configPath, csaTestIdle)
	require.NoError(t, w.Configure(t.Context(), []byte(config), log.NewEntry(logger), metrics.AcquisitionMetricsLevelFull))

	w.AppsecRuntime.InBandRules = []appsec.AppsecCollection{{NativeRules: []string{
		`SecRule ARGS|REQUEST_HEADERS "@contains evil" "id:1,phase:2,log,deny,msg:'evil'"`,
	}}}
	require.NoError(t, w.buildRunners())

	events := make(chan pipeline.Event, 128)
	w.AppsecRuntime.OutChan = events

	runners := &tomb.Tomb{}
	for _, runner := range w.AppsecRunners {
		runners.Go(func() error { return runner.Run(t.Context(), runners) })
	}

	listenConfig := &net.ListenConfig{}
	tcp, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	// Not t.TempDir(): its long names don't fit in a socket address.
	socketDir, err := os.MkdirTemp("", "csa") //nolint:usetesting
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })

	socket := filepath.Join(socketDir, "s")
	unix, err := listenConfig.Listen(t.Context(), "unix", socket)
	require.NoError(t, err)

	for _, listener := range []net.Listener{tcp, unix} {
		go func() { _ = w.server.Serve(listener) }()
	}

	t.Cleanup(func() {
		_ = w.server.Close()

		runners.Kill(nil)
		_ = runners.Wait()
	})

	return &csaTestEngine{tcp: tcp.Addr().String(), unix: socket, events: events}
}

func csaFrame(frameType byte, payload []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{frameType, 0x80}, uint32(len(payload)))
	return append(b, payload...)
}

type csaTestRequest struct {
	target  string
	flags   byte
	ip      string
	headers [][2]string
	body    string
}

func (r csaTestRequest) envelope() []byte {
	var meta []byte

	field := func(key byte, value string) {
		meta = binary.BigEndian.AppendUint16(append(meta, key), uint16(len(value)))
		meta = append(meta, value...)
	}
	field(1, "POST")
	field(2, r.target)
	field(3, "HTTP/1.1")
	field(4, r.ip)
	field(6, "example.com")
	field(7, "tx")
	field(8, string([]byte{r.flags}))

	out := append([]byte("CSA\x01"), csaFrame(1, meta)...)

	for _, h := range r.headers {
		payload := binary.BigEndian.AppendUint16(nil, uint16(len(h[0])))
		out = append(out, csaFrame(2, append(payload, h[0]+h[1]...))...)
	}

	out = append(out, csaFrame(3, nil)...)
	out = append(out, csaFrame(4, []byte(r.body))...)

	return append(out, csaFrame(5, binary.BigEndian.AppendUint64([]byte{0}, uint64(len(r.body))))...)
}

func doRequest(t *testing.T, r *http.Request) (int, string) {
	t.Helper()

	resp, err := http.DefaultClient.Do(r)
	require.NoError(t, err)

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, string(body)
}

func (e *csaTestEngine) post(t *testing.T, path, key string, body []byte) (int, string) {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+e.tcp+path, bytes.NewReader(body))
	require.NoError(t, err)
	r.Header.Set(appsec.APIKeyHeaderName, key)

	return doRequest(t, r)
}

func (e *csaTestEngine) postV1(t *testing.T, req csaTestRequest) (int, string) {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+e.tcp+"/", strings.NewReader(req.body))
	require.NoError(t, err)

	for _, h := range req.headers {
		r.Header.Add(h[0], h[1])
	}

	r.Header.Set(appsec.APIKeyHeaderName, csaTestKey)
	r.Header.Set(appsec.IPHeaderName, req.ip)
	r.Header.Set(appsec.URIHeaderName, req.target)
	r.Header.Set(appsec.VerbHeaderName, http.MethodPost)
	r.Header.Set(appsec.HostHeaderName, "example.com")
	r.Header.Set(appsec.HTTPVersionHeaderName, "11")
	r.Header.Set(appsec.TransactionIDHeaderName, "tx")

	return doRequest(t, r)
}

func (e *csaTestEngine) drainEvents() []map[string]string {
	events := []map[string]string{}

	for {
		select {
		case evt := <-e.events:
			events = append(events, evt.Parsed)
		default:
			return events
		}
	}
}

func requireBan(t *testing.T, status int, body string) {
	t.Helper()

	require.Equal(t, http.StatusForbidden, status)

	var verdict appsec.BodyResponse
	require.NoError(t, json.Unmarshal([]byte(body), &verdict))
	require.Equal(t, appsec.BodyResponse{Action: "ban", HTTPStatus: http.StatusForbidden}, verdict)
}

// The same client request gets the same verdict and events from both protocols.
func TestCSAVerdictMatchesV1(t *testing.T) {
	form := [2]string{"Content-Type", "application/x-www-form-urlencoded"}

	tests := []struct {
		name    string
		request csaTestRequest
		blocked bool
	}{
		{name: "clean", request: csaTestRequest{target: "/?a=b", headers: [][2]string{form}, body: "a=b"}},
		{name: "query", request: csaTestRequest{target: "/?a=evil"}, blocked: true},
		{name: "header", request: csaTestRequest{target: "/", headers: [][2]string{{"X-A", "evil"}}}, blocked: true},
		{name: "body", request: csaTestRequest{target: "/", headers: [][2]string{form}, body: "a=evil"}, blocked: true},
		{name: "malformed target", request: csaTestRequest{target: "/%zz"}, blocked: true},
		{name: "hook on req", request: csaTestRequest{target: "/hook", headers: [][2]string{{"x-hook", "1"}}}, blocked: true},
	}

	engine := newCSATestEngine(t, "/", `
pre_eval:
  - filter: req.URL.Path == "/hook" && req.Header.Get("X-Hook") == "1" && req.Host == "example.com"
    apply: [DropRequest("hook")]
`)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.request.ip = "192.0.2.10"

			v1Status, v1Body := engine.postV1(t, tc.request)
			v1Events := engine.drainEvents()

			status, body := engine.post(t, "/_csa", csaTestKey, tc.request.envelope())
			events := engine.drainEvents()

			require.Equal(t, tc.blocked, status == http.StatusForbidden)
			require.Equal(t, tc.blocked, len(events) > 0)
			require.Equal(t, v1Status, status)
			require.JSONEq(t, v1Body, body)
			require.Equal(t, v1Events, events)
		})
	}
}

// net/http answers 400 to these headers, which bouncers treat as "let it through". They must reach
// both the WAF and the hooks.
func TestCSAHeadersInvalidForNetHTTP(t *testing.T) {
	engine := newCSATestEngine(t, "/", `
pre_eval:
  - filter: 'any(values(req.Header), "hook" in #)'
    apply: [DropRequest("hook")]
`)

	for _, name := range []string{"x foo", "x(foo)", "x\x00foo", "x-\xff"} {
		for value, expected := range map[string]int{
			"ok\x00\r\n":   http.StatusOK,
			"\x00\r\nevil": http.StatusForbidden, // WAF rule
			"hook":         http.StatusForbidden,
		} {
			t.Run(fmt.Sprintf("%q %q", name, value), func(t *testing.T) {
				request := csaTestRequest{target: "/", ip: "192.0.2.1", headers: [][2]string{{name, value}}}

				status, _ := engine.post(t, "/_csa", csaTestKey, request.envelope())
				require.Equal(t, expected, status)
			})
		}
	}
}

func TestCSAEndpointPath(t *testing.T) {
	for path, endpoint := range map[string]string{"/": "/_csa", "/appsec": "/appsec/_csa", "/waf/": "/waf/_csa"} {
		t.Run(path, func(t *testing.T) {
			engine := newCSATestEngine(t, path, "")

			status, _ := engine.post(t, endpoint, csaTestKey, csaTestRequest{target: "/", ip: "192.0.2.1"}.envelope())
			require.Equal(t, http.StatusOK, status)

			// Must not fall through to the v1 handler.
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+engine.tcp+endpoint, http.NoBody)
			require.NoError(t, err)

			status, _ = doRequest(t, r)
			require.Equal(t, http.StatusMethodNotAllowed, status)
		})
	}
}

func TestCSAMalformed(t *testing.T) {
	// A monitoring-only setup: malformed envelopes are banned anyway.
	engine := newCSATestEngine(t, "/", "default_remediation: allow\n")

	valid := csaTestRequest{target: "/", ip: "192.0.2.1"}.envelope()
	labels := []string{"127.0.0.1", t.Name()}

	for reason, body := range map[string][]byte{
		"unexpected_eof": valid[:len(valid)-1],
		"bad_magic":      []byte("GET / HTTP/1.1"),
		"trailing_data":  append(bytes.Clone(valid), 0),
	} {
		t.Run(reason, func(t *testing.T) {
			processed := testutil.ToFloat64(metrics.AppsecReqCounter.WithLabelValues(labels...))
			blocked := testutil.ToFloat64(metrics.AppsecBlockCounter.WithLabelValues(labels...))
			malformed := testutil.ToFloat64(metrics.AppsecMalformedEnvelopes.WithLabelValues(append(labels, reason)...))

			status, response := engine.post(t, "/_csa", csaTestKey, body)
			requireBan(t, status, response)

			require.InDelta(t, malformed+1, testutil.ToFloat64(metrics.AppsecMalformedEnvelopes.WithLabelValues(append(labels, reason)...)), 0)
			require.InDelta(t, processed+1, testutil.ToFloat64(metrics.AppsecReqCounter.WithLabelValues(labels...)), 0)
			require.InDelta(t, blocked+1, testutil.ToFloat64(metrics.AppsecBlockCounter.WithLabelValues(labels...)), 0)
		})
	}

	require.Empty(t, engine.drainEvents())
}

func TestCSAHeadersRebuilt(t *testing.T) {
	engine := newCSATestEngine(t, "/", `
pre_eval:
  - filter: HeadersRebuilt
    apply: [DropRequest("rebuilt headers")]
`)

	for flags, expected := range map[byte]int{
		0x01: http.StatusForbidden,
		0x04: http.StatusOK, // HEADERS_INCOMPLETE
	} {
		status, _ := engine.post(t, "/_csa", csaTestKey, csaTestRequest{target: "/", ip: "192.0.2.1", flags: flags}.envelope())
		require.Equal(t, expected, status)
	}
}

func TestCSAHeadersIncomplete(t *testing.T) {
	request := csaTestRequest{target: "/", ip: "192.0.2.1", flags: 0x04}

	t.Run("inspected by default", func(t *testing.T) {
		engine := newCSATestEngine(t, "/", "")
		incomplete := testutil.ToFloat64(metrics.AppsecIncompleteHeaders.WithLabelValues("127.0.0.1", t.Name()))

		status, _ := engine.post(t, "/_csa", csaTestKey, request.envelope())
		require.Equal(t, http.StatusOK, status)
		require.InDelta(t, incomplete+1, testutil.ToFloat64(metrics.AppsecIncompleteHeaders.WithLabelValues("127.0.0.1", t.Name())), 0)
	})

	t.Run("dropped by a hook", func(t *testing.T) {
		engine := newCSATestEngine(t, "/", `
pre_eval:
  - filter: HeadersIncomplete
    apply: [DropRequest("incomplete headers")]
`)

		status, response := engine.post(t, "/_csa", csaTestKey, request.envelope())
		requireBan(t, status, response)

		request.flags = 0
		status, _ = engine.post(t, "/_csa", csaTestKey, request.envelope())
		require.Equal(t, http.StatusOK, status)
	})
}

// A bouncer writes everything before it reads. The body is larger than what the socket buffers and
// net/http absorb, so without the engine reading it all, the write fails or blocks.
func TestCSAReadsWholeBody(t *testing.T) {
	const size = 32 << 20

	engine := newCSATestEngine(t, "/", "")

	tests := []struct {
		name   string
		key    string
		prefix string
		status int
	}{
		{name: "malformed", key: csaTestKey, prefix: "nope", status: http.StatusForbidden},
		{name: "unsupported version", key: csaTestKey, prefix: "CSA\x02", status: http.StatusUnsupportedMediaType},
		{name: "unauthorized", key: "wrong", prefix: "CSA\x01", status: http.StatusUnauthorized},
	}
	for _, network := range []string{"tcp", "unix"} {
		for _, tc := range tests {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				conn := engine.dial(t, network)
				reader := bufio.NewReader(conn)

				// Twice, to check that the connection is still usable.
				for range 2 {
					_, err := fmt.Fprintf(conn, "POST /_csa HTTP/1.1\r\nHost: x\r\n%s: %s\r\nContent-Length: %d\r\n\r\n%s",
						appsec.APIKeyHeaderName, tc.key, size, tc.prefix)
					require.NoError(t, err)

					_, err = conn.Write(make([]byte, size-len(tc.prefix)))
					require.NoError(t, err)

					resp, err := http.ReadResponse(reader, nil)
					require.NoError(t, err)

					_, err = io.Copy(io.Discard, resp.Body)
					require.NoError(t, err)
					require.NoError(t, resp.Body.Close())
					require.Equal(t, tc.status, resp.StatusCode)
				}
			})
		}
	}
}

func (e *csaTestEngine) dial(t *testing.T, network string) net.Conn {
	t.Helper()

	addr := e.tcp
	if network == "unix" {
		addr = e.unix
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(20*time.Second)))

	return conn
}

func TestCSAReadDeadline(t *testing.T) {
	engine := newCSATestEngine(t, "/", "")
	envelope := csaTestRequest{target: "/", ip: "192.0.2.1"}.envelope()

	send := func(t *testing.T, network string, chunks [][]byte, pause time.Duration) (int, string, bool) {
		t.Helper()

		conn := engine.dial(t, network)

		_, err := fmt.Fprintf(conn, "POST /_csa HTTP/1.1\r\nHost: x\r\n%s: %s\r\nContent-Length: %d\r\n\r\n",
			appsec.APIKeyHeaderName, csaTestKey, len(envelope))
		require.NoError(t, err)

		for _, chunk := range chunks {
			_, err = conn.Write(chunk)
			require.NoError(t, err)
			time.Sleep(pause)
		}

		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)

		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		return resp.StatusCode, string(body), resp.Close
	}

	for _, network := range []string{"tcp", "unix"} {
		t.Run(network+"/stalled sender is blocked", func(t *testing.T) {
			status, body, closed := send(t, network, [][]byte{envelope[:20]}, 0)
			requireBan(t, status, body)
			require.True(t, closed)
		})

		t.Run(network+"/slow sender making progress is not", func(t *testing.T) {
			var chunks [][]byte
			for i := range 6 {
				chunks = append(chunks, envelope[i*10:(i+1)*10])
			}

			chunks = append(chunks, envelope[60:])

			// Longer than the idle timeout in total, not between two writes.
			status, _, closed := send(t, network, chunks, csaTestIdle/3)
			require.Equal(t, http.StatusOK, status)
			require.False(t, closed)
		})
	}
}

// The idle timeout restarts on every read, so only the end time stops an endless sender.
func TestEnvelopeReaderEnd(t *testing.T) {
	done := make(chan error, 1)

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		reader := &envelopeReader{
			body: r.Body,
			conn: http.NewResponseController(rw),
			end:  time.Now().Add(csaTestIdle),
		}
		reader.finish()

		done <- reader.err
	}))
	defer server.Close()

	pr, pw := io.Pipe()
	defer pr.Close()

	go func() {
		for {
			if _, err := pw.Write([]byte("x")); err != nil {
				return
			}

			time.Sleep(csaTestIdle / 30)
		}
	}()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, pr)
	require.NoError(t, err)

	go func() {
		if resp, err := http.DefaultClient.Do(r); err == nil {
			_ = resp.Body.Close()
		}
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(10 * time.Second):
		require.Fail(t, "the reader never stopped")
	}
}
