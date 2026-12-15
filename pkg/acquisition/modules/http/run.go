package httpacquisition

import (
	"compress/gzip"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/go-cs-lib/trace"

	"github.com/crowdsecurity/crowdsec/pkg/csnet"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// A gzip.Reader allocates ~45KB of decompression state, too much to pay per request.
var gzipReaderPool sync.Pool

func getGzipReader(r io.Reader) (*gzip.Reader, error) {
	gz, ok := gzipReaderPool.Get().(*gzip.Reader)
	if !ok {
		return gzip.NewReader(r)
	}

	if err := gz.Reset(r); err != nil {
		gzipReaderPool.Put(gz)
		return nil, err
	}

	return gz, nil
}

func putGzipReader(gz *gzip.Reader) {
	_ = gz.Close()
	gzipReaderPool.Put(gz)
}

func authorizeRequest(r *http.Request, hc *Configuration) error {
	if hc.AuthType == "basic_auth" {
		username, password, ok := r.BasicAuth()
		if !ok {
			return errors.New("missing basic auth")
		}

		if username != hc.BasicAuth.Username || password != hc.BasicAuth.Password {
			return errors.New("invalid basic auth")
		}
	}

	if hc.AuthType == "headers" {
		for key, value := range hc.Headers {
			if r.Header.Get(key) != value {
				return errors.New("invalid headers")
			}
		}
	}

	return nil
}

func rejectBody(w http.ResponseWriter, err error) error {
	if maxBytesErr, ok := errors.AsType[*http.MaxBytesError](err); ok {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return fmt.Errorf("body size exceeds max body size: %d", maxBytesErr.Limit)
	}

	w.WriteHeader(http.StatusBadRequest)

	return fmt.Errorf("failed to read body: %w", err)
}

func (s *Source) processRequest(w http.ResponseWriter, r *http.Request, hc *Configuration, out chan pipeline.Event) error {
	// Shortcut for clients announcing an oversized body, so we don't read it at all.
	if hc.MaxBodySize != nil && r.ContentLength > *hc.MaxBodySize {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return fmt.Errorf("body size exceeds max body size: %d > %d", r.ContentLength, *hc.MaxBodySize)
	}

	srcHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return err
	}

	// Content-Length can be absent (chunked, HTTP/2) or a lie, so bound what we actually read.
	// This also caps gzip streams that consume input without producing output.
	if hc.MaxBodySize != nil {
		r.Body = http.MaxBytesReader(w, r.Body, *hc.MaxBodySize)
	}

	defer r.Body.Close()

	if s.logger.Logger.IsLevelEnabled(log.TraceLevel) {
		s.logger.Tracef("processing request from '%s' with method '%s' and path '%s'", r.RemoteAddr, r.Method, r.URL.Path)

		bodyContent, err := httputil.DumpRequest(r, true)
		if err != nil {
			s.logger.Errorf("failed to dump request: %s", err)
		} else {
			s.logger.Tracef("request body: %s", bodyContent)
		}
	}

	reader := r.Body

	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := getGzipReader(r.Body)
		if err != nil {
			return rejectBody(w, err)
		}

		defer putGzipReader(gz)

		reader = gz
		if hc.MaxBodySize != nil {
			reader = http.MaxBytesReader(w, gz, *hc.MaxBodySize)
		}
	}

	var counter prometheus.Counter

	switch s.metricsLevel {
	case metrics.AcquisitionMetricsLevelAggregated:
		counter = metrics.HTTPDataSourceLinesRead.With(prometheus.Labels{"path": hc.Path, "src": "", "datasource_type": ModuleName, "acquis_type": hc.Labels["type"]})
	case metrics.AcquisitionMetricsLevelFull:
		counter = metrics.HTTPDataSourceLinesRead.With(prometheus.Labels{"path": hc.Path, "src": srcHost, "datasource_type": ModuleName, "acquis_type": hc.Labels["type"]})
	case metrics.AcquisitionMetricsLevelNone:
		// No metrics for this level
	}

	// Same leniency as encoding/json: events are forwarded verbatim, not validated.
	decoder := jsontext.NewDecoder(reader, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	traceEnabled := s.logger.Logger.IsLevelEnabled(log.TraceLevel)

	// Line.Time is only informative for this streaming-only source, and time.Now() is
	// slow on some VM clock sources, so take it once per request instead of per line.
	now := time.Now().UTC()

	for {
		message, err := decoder.ReadValue()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}

			return rejectBody(w, err)
		}

		line := pipeline.Line{
			Raw:     string(message),
			Src:     srcHost,
			Time:    now,
			Labels:  hc.Labels,
			Process: true,
			Module:  s.GetName(),
		}

		if s.metricsLevel == metrics.AcquisitionMetricsLevelAggregated {
			line.Src = hc.Path
		}

		evt := pipeline.MakeEvent(s.Config.UseTimeMachine, pipeline.LOG, true)
		evt.Line = line

		if counter != nil {
			counter.Inc()
		}

		// Guarded because boxing line into Tracef's arguments allocates even when trace is off.
		if traceEnabled {
			s.logger.Tracef("line to send: %+v", line)
		}

		out <- evt
	}

	return nil
}

func (s *Source) RunServer(ctx context.Context, out chan pipeline.Event, t *tomb.Tomb) error {
	mux := http.NewServeMux()
	mux.HandleFunc(s.Config.Path, func(w http.ResponseWriter, r *http.Request) {
		if err := authorizeRequest(r, &s.Config); err != nil {
			s.logger.Errorf("failed to authorize request from '%s': %s", r.RemoteAddr, err)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)

			return
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead: // Return a 200 if the auth was successful
			s.logger.Infof("successful %s request from '%s'", r.Method, r.RemoteAddr)
			w.WriteHeader(http.StatusOK)

			if _, err := w.Write([]byte("OK")); err != nil {
				s.logger.Errorf("failed to write response: %v", err)
			}

			return
		case http.MethodPost: // POST is handled below
		default:
			s.logger.Errorf("method not allowed: %s", r.Method)
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		if r.RemoteAddr == "@" {
			// We check if request came from unix socket and if so we set to loopback
			r.RemoteAddr = "127.0.0.1:65535"
		}

		err := s.processRequest(w, r, &s.Config, out)
		if err != nil {
			s.logger.Errorf("failed to process request from '%s': %s", r.RemoteAddr, err)
			return
		}

		if s.Config.CustomHeaders != nil {
			for key, value := range s.Config.CustomHeaders {
				w.Header().Set(key, value)
			}
		}

		if s.Config.CustomStatusCode != nil {
			w.WriteHeader(*s.Config.CustomStatusCode)
		} else {
			w.WriteHeader(http.StatusOK)
		}

		if _, err := w.Write([]byte("OK")); err != nil {
			s.logger.Errorf("failed to write response: %v", err)
		}
	})

	s.Server = &http.Server{
		Addr:      s.Config.ListenAddr,
		Handler:   mux,
		Protocols: &http.Protocols{},
	}

	s.Server.Protocols.SetHTTP1(true)
	s.Server.Protocols.SetUnencryptedHTTP2(true)
	s.Server.Protocols.SetHTTP2(true)

	if s.Config.Timeout != nil {
		s.Server.ReadTimeout = *s.Config.Timeout
	}

	if s.Config.TLS != nil {
		tlsConfig, err := s.Config.NewTLSConfig()
		if err != nil {
			return fmt.Errorf("failed to create tls config: %w", err)
		}

		s.logger.Tracef("tls config: %+v", tlsConfig)
		s.Server.TLSConfig = tlsConfig
	}

	listenConfig := &net.ListenConfig{}

	t.Go(func() error {
		defer trace.ReportPanic()

		if s.Config.ListenSocket == "" {
			return nil
		}

		s.logger.Infof("creating unix socket on %s", s.Config.ListenSocket)
		_ = os.Remove(s.Config.ListenSocket)

		listener, err := listenConfig.Listen(ctx, "unix", s.Config.ListenSocket)
		if err != nil {
			return csnet.WrapSockErr(err, s.Config.ListenSocket)
		}

		if s.Config.TLS != nil {
			err := s.Server.ServeTLS(listener, s.Config.TLS.ServerCert, s.Config.TLS.ServerKey)
			if err != nil && err != http.ErrServerClosed {
				return fmt.Errorf("https server failed: %w", err)
			}
		} else {
			err := s.Server.Serve(listener)
			if err != nil && err != http.ErrServerClosed {
				return fmt.Errorf("http server failed: %w", err)
			}
		}

		return nil
	})

	t.Go(func() error {
		defer trace.ReportPanic()

		if s.Config.ListenAddr == "" {
			return nil
		}

		if s.Config.TLS != nil {
			s.logger.Infof("start https server on %s", s.Config.ListenAddr)

			err := s.Server.ListenAndServeTLS(s.Config.TLS.ServerCert, s.Config.TLS.ServerKey)
			if err != nil && err != http.ErrServerClosed {
				return fmt.Errorf("https server failed: %w", err)
			}
		} else {
			s.logger.Infof("start http server on %s", s.Config.ListenAddr)

			err := s.Server.ListenAndServe()
			if err != nil && err != http.ErrServerClosed {
				return fmt.Errorf("http server failed: %w", err)
			}
		}

		return nil
	})

	<-t.Dying()

	s.logger.Infof("%s datasource stopping", s.GetName())

	if err := s.Server.Close(); err != nil {
		return fmt.Errorf("while closing %s server: %w", s.GetName(), err)
	}

	return nil
}

func (s *Source) StreamingAcquisition(ctx context.Context, out chan pipeline.Event, t *tomb.Tomb) error {
	s.logger.Debugf("start http server on %s", s.Config.ListenAddr)

	t.Go(func() error {
		defer trace.ReportPanic()
		return s.RunServer(ctx, out, t)
	})

	return nil
}
