package appsecacquisition

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/csa"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
)

const (
	// csaPath is relative to the configured path.
	csaPath = "/_csa"

	// envelopeReadTimeout bounds the transfer of an envelope, even one that makes progress.
	envelopeReadTimeout = 30 * time.Second
)

// envelopeReader reads the body of a request, for at most idle between two reads (0 means no limit)
// and never after end.
type envelopeReader struct {
	body io.Reader
	conn *http.ResponseController
	idle time.Duration
	end  time.Time
	err  error
}

func (e *envelopeReader) Read(p []byte) (int, error) {
	// A read after a timeout would get a new deadline.
	if e.err != nil {
		return 0, e.err
	}

	deadline := e.end
	if idleEnd := time.Now().Add(e.idle); e.idle > 0 && idleEnd.Before(deadline) {
		deadline = idleEnd
	}

	if e.err = e.conn.SetReadDeadline(deadline); e.err != nil {
		return 0, e.err
	}

	var n int
	n, e.err = e.body.Read(p)

	return n, e.err
}

// finish discards what is left of the body: a bouncer that is still writing when it gets the
// response may never read it.
func (e *envelopeReader) finish() {
	_, _ = io.Copy(io.Discard, e)

	// net/http cancels the request's context if the deadline expires during the evaluation. When the
	// body was not read to its end, it must stay expired: net/http then closes the connection.
	if errors.Is(e.err, io.EOF) {
		_ = e.conn.SetReadDeadline(time.Time{})
	}
}

// csaHandler evaluates requests forwarded in a CSA envelope. Bouncers let the request through on
// an error status, so anything a client can cause must end up in a verdict.
func (w *Source) csaHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)

		return
	}

	authErr := w.checkAuth(r.Context(), r.Header.Get(appsec.APIKeyHeaderName))

	reader := &envelopeReader{
		body: r.Body,
		conn: http.NewResponseController(rw),
		idle: *w.config.BodyReadTimeout,
		end:  time.Now().Add(envelopeReadTimeout),
	}

	var (
		env       *csa.Envelope
		decodeErr error
	)

	if authErr == nil {
		env, decodeErr = csa.Decode(reader, w.AppsecRuntime.BodySettings.EffectiveMaxSize())
	}

	reader.finish()

	switch {
	case authErr != nil:
		w.logger.Errorf("Unauthorized request from '%s': %s", r.RemoteAddr, authErr)
		rw.WriteHeader(http.StatusUnauthorized)
	case errors.Is(decodeErr, csa.ErrUnsupportedVersion):
		w.logger.Errorf("Request from '%s': %s", r.RemoteAddr, decodeErr)
		w.writeCapabilities(rw, http.StatusUnsupportedMediaType)
	case decodeErr != nil:
		w.blockMalformed(rw, r, decodeErr)
	default:
		parsedRequest := appsec.NewParsedRequestFromEnvelope(r.Context(), env, r.RemoteAddr, w.AppsecRuntime.BodySettings, w.logger)

		if parsedRequest.HeadersIncomplete {
			w.logger.Warnf("Request %s from '%s' has headers that the bouncer could not forward", parsedRequest.UUID, parsedRequest.ClientIP)
			metrics.AppsecIncompleteHeaders.With(prometheus.Labels{"source": parsedRequest.RemoteAddrNormalized, "appsec_engine": w.config.Name}).Inc()
		}

		w.evaluate(rw, parsedRequest)
	}
}

// blockMalformed always bans: default_remediation may not block, or may need the request.
func (w *Source) blockMalformed(rw http.ResponseWriter, r *http.Request, err error) {
	reason := csa.ReasonReadError

	var malformed *csa.MalformedError
	if errors.As(err, &malformed) {
		reason = malformed.Reason
	}

	w.logger.Warnf("Blocking request from '%s': %s", r.RemoteAddr, err)

	_, source := appsec.BouncerAddr(r.RemoteAddr)
	labels := prometheus.Labels{"source": source, "appsec_engine": w.config.Name}

	metrics.AppsecReqCounter.With(labels).Inc()
	metrics.AppsecBlockCounter.With(labels).Inc()
	metrics.AppsecMalformedEnvelopes.With(prometheus.Labels{"source": source, "appsec_engine": w.config.Name, "reason": string(reason)}).Inc()

	w.writeVerdict(rw, appsec.AppsecTempResponse{InBandInterrupt: true, Action: appsec.BanRemediation}, w.logger)
}
