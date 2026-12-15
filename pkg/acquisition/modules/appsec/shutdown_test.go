package appsecacquisition

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
)

func TestAppsecHandlerStopsWaiting(t *testing.T) {
	shutdown := func(lifecycle *tomb.Tomb, _ context.CancelFunc) { lifecycle.Kill(nil) }
	disconnect := func(_ *tomb.Tomb, cancel context.CancelFunc) { cancel() }

	for _, tt := range []struct {
		name       string
		dispatched bool
		stop       func(*tomb.Tomb, context.CancelFunc)
	}{
		{name: "shutdown_before_dispatch", stop: shutdown},
		{name: "shutdown_after_dispatch", dispatched: true, stop: shutdown},
		{name: "disconnect_before_dispatch", stop: disconnect},
		{name: "disconnect_after_dispatch", dispatched: true, stop: disconnect},
		{name: "normal_response", dispatched: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := authTestSource(t, "http://lapi.invalid", time.Second)
			w.config.BodyReadTimeout = ptr.Of(time.Second)
			w.config.Name = "test"
			w.AppsecRuntime = &appsec.AppsecRuntimeConfig{}
			w.AuthCache.Set("valid-key", time.Now().Add(time.Minute))
			w.InChan = make(chan appsec.ParsedRequest)

			var lifecycle tomb.Tomb
			w.shutdown = lifecycle.Dying()
			defer lifecycle.Kill(nil)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequest(http.MethodPost, "http://example.test/", http.NoBody).WithContext(ctx)
			req.Header.Set(appsec.APIKeyHeaderName, "valid-key")
			req.Header.Set(appsec.IPHeaderName, "192.0.2.1")
			req.Header.Set(appsec.URIHeaderName, "/")
			req.Header.Set(appsec.VerbHeaderName, http.MethodPost)

			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				w.appsecHandler(rec, req)
			}()

			var received appsec.ParsedRequest
			if tt.dispatched {
				select {
				case received = <-w.InChan:
				case <-time.After(2 * time.Second):
					t.Fatal("handler did not dispatch the request")
				}
			}

			wantStatus := http.StatusServiceUnavailable
			if tt.stop == nil {
				wantStatus = http.StatusForbidden
				select {
				case received.ResponseChannel <- appsec.AppsecTempResponse{
					Action: appsec.BanRemediation, BouncerHTTPResponseCode: wantStatus, UserHTTPResponseCode: wantStatus,
				}:
				case <-time.After(2 * time.Second):
					t.Fatal("runner response remained blocked")
				}
			} else {
				tt.stop(&lifecycle, cancel)
			}

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				// Unblock the old handler if the regression returns.
				if !tt.dispatched {
					select {
					case received = <-w.InChan:
					case <-done:
					case <-time.After(time.Second):
					}
				}
				if received.ResponseChannel != nil {
					select {
					case received.ResponseChannel <- appsec.AppsecTempResponse{BouncerHTTPResponseCode: http.StatusOK, UserHTTPResponseCode: http.StatusOK}:
					case <-done:
					case <-time.After(time.Second):
					}
				}
				t.Fatal("handler remained blocked after cancellation")
			}
			require.Equal(t, wantStatus, rec.Code)

			if tt.dispatched && tt.stop != nil {
				// Exercise the actual channel created by the HTTP handler.
				select {
				case received.ResponseChannel <- appsec.AppsecTempResponse{}:
				default:
					t.Fatal("late runner reply would block")
				}
			}
		})
	}
}

func TestShutdownHTTPServer(t *testing.T) {
	for _, force := range []bool{false, true} {
		name := "graceful"
		if force {
			name = "forced"
		}

		t.Run(name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			shuttingDown := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(entered)
				<-release
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			server.Config.RegisterOnShutdown(func() { close(shuttingDown) })

			type result struct {
				status int
				err    error
			}
			client := server.Client()
			client.Timeout = 3 * time.Second
			clientDone := make(chan result, 1)
			go func() {
				resp, err := client.Get(server.URL)
				if err != nil {
					clientDone <- result{err: err}
					return
				}
				defer resp.Body.Close()
				clientDone <- result{status: resp.StatusCode}
			}()

			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("HTTP handler did not start")
			}

			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			timeout := time.Second
			if force {
				timeout = 100 * time.Millisecond
			}
			stopped := make(chan error, 1)
			go func() {
				stopped <- (&Source{server: server.Config}).shutdownHTTPServer(ctx, timeout)
			}()

			select {
			case <-shuttingDown:
			case <-time.After(2 * time.Second):
				t.Fatal("HTTP shutdown did not start")
			}
			if !force {
				close(release)
			}

			select {
			case err := <-stopped:
				if force {
					require.ErrorIs(t, err, context.DeadlineExceeded)
				} else {
					require.NoError(t, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("HTTP shutdown did not finish")
			}

			select {
			case got := <-clientDone:
				if force {
					require.Error(t, got.err)
					require.NotErrorIs(t, got.err, context.DeadlineExceeded, "client timed out instead of being disconnected")
				} else {
					require.NoError(t, got.err)
					require.Equal(t, http.StatusNoContent, got.status)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("HTTP client did not exit")
			}
		})
	}
}
