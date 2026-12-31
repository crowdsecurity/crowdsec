package appsec

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/csa"
	"github.com/crowdsecurity/crowdsec/pkg/exprhelpers"
)

// NewParsedRequestFromEnvelope generates the ParsedRequest of a CSA envelope, decoded with the size
// limit of bodySettings. remoteAddr is the bouncer's address. Hooks and events must not be able to
// tell the result from the one NewParsedRequestFromRequest gives for the same client request.
func NewParsedRequestFromEnvelope(ctx context.Context, env *csa.Envelope, remoteAddr string, bodySettings BodySettings, logger *log.Entry) ParsedRequest {
	meta := env.Meta

	transactionID := meta.TransactionID
	if transactionID == "" {
		transactionID = uuid.New().String()
	}

	parsedURL, protocolErrors := parseRequestTarget(meta.Target)
	headers, transferEncoding := serverHeaders(env.Headers)

	oversized := env.Truncated || env.BodySize > uint64(bodySettings.EffectiveMaxSize())
	body, bodyTruncated, bodySizeExceeded := applyBodySettings(env.Body, oversized, headers.Values("Content-Encoding"), bodySettings, logger)

	contentLength := int64(env.BodySize)
	if env.Truncated || len(transferEncoding) > 0 {
		contentLength = -1
	}

	httpRequest := (&http.Request{
		Method:           meta.Method,
		URL:              parsedURL,
		Header:           headers.Clone(),
		Body:             io.NopCloser(bytes.NewReader(body)),
		ContentLength:    contentLength,
		TransferEncoding: transferEncoding,
		Host:             meta.Authority,
		RemoteAddr:       meta.ClientIP,
		RequestURI:       meta.Target,
	}).WithContext(ctx)
	httpRequest.Proto, httpRequest.ProtoMajor, httpRequest.ProtoMinor = parseProtocol(meta.Protocol)

	bouncerAddr, bouncerIP := BouncerAddr(remoteAddr)

	return ParsedRequest{
		RemoteAddr:           bouncerAddr,
		UUID:                 transactionID,
		ClientHost:           meta.Authority,
		ClientIP:             meta.ClientIP,
		ClientPort:           meta.ClientPort,
		URI:                  meta.Target,
		Method:               meta.Method,
		Host:                 meta.Authority,
		Headers:              headers,
		WireHeaders:          wireHeaders(env),
		HeadersIncomplete:    meta.HeadersIncomplete,
		HeadersRebuilt:       meta.HeadersRebuilt,
		URL:                  parsedURL,
		Proto:                httpRequest.Proto,
		Body:                 body,
		BodyTruncated:        bodyTruncated,
		BodySizeExceeded:     bodySizeExceeded,
		ProtocolErrors:       protocolErrors,
		Args:                 exprhelpers.ParseQuery(parsedURL.RawQuery),
		TransferEncoding:     transferEncoding,
		ResponseChannel:      make(chan AppsecTempResponse),
		RemoteAddrNormalized: bouncerIP,
		HTTPRequest:          httpRequest,
	}
}

// serverHeaders returns the headers as net/http's server would expose them, and the values of
// Transfer-Encoding. Hooks and JA4H depend on the header names it leaves out.
func serverHeaders(wire []csa.Header) (http.Header, []string) {
	headers := make(http.Header, len(wire))
	for _, h := range wire {
		headers.Add(h.Name, h.Value)
	}

	transferEncoding := headers.Values("Transfer-Encoding")
	if len(transferEncoding) > 0 {
		headers.Del("Content-Length")
	}

	headers.Del("Transfer-Encoding")
	headers.Del("Host")

	// NewParsedRequestFromRequest can't tell an empty User-Agent from a missing one.
	if headers.Get("User-Agent") == "" {
		headers.Del("User-Agent")
	}

	return headers, transferEncoding
}

// wireHeaders returns the headers for the WAF. It is never nil, even without headers: nil means the
// request doesn't come from an envelope.
func wireHeaders(env *csa.Envelope) []csa.Header {
	headers := slices.Clone(env.Headers)
	if headers == nil {
		headers = []csa.Header{}
	}

	isHost := func(h csa.Header) bool { return strings.EqualFold(h.Name, "Host") }

	// HTTP/2 clients send :authority instead.
	if env.Meta.Authority != "" && !slices.ContainsFunc(headers, isHost) {
		headers = append(headers, csa.Header{Name: "Host", Value: env.Meta.Authority})
	}

	return headers
}

// parseProtocol returns the normalized protocol, its major and its minor version. The versions are
// 0 for an unknown protocol.
func parseProtocol(proto string) (string, int, int) {
	switch proto {
	case "HTTP/2", "HTTP/2.0":
		return "HTTP/2", 2, 0
	case "HTTP/3", "HTTP/3.0":
		return "HTTP/3", 3, 0
	}

	major, minor, _ := http.ParseHTTPVersion(proto)

	return proto, major, minor
}
