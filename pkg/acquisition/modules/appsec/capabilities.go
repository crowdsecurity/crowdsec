package appsecacquisition

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/crowdsecurity/go-cs-lib/version"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/csa"
)

const (
	// capabilitiesPath is relative to the configured path.
	capabilitiesPath = "/_capabilities"

	capabilitiesContentType = "application/vnd.crowdsec.appsec.capabilities+json"
	capabilitiesHeaderName  = "X-Crowdsec-Appsec-Capabilities"
	capabilitiesTTL         = 5 * time.Minute
)

// capabilities tells bouncers how to forward requests to this engine.
type capabilities struct {
	RequestFormats  []string           `json:"request_formats"` // most preferred first
	ResponseFormats []string           `json:"response_formats"`
	Limits          capabilitiesLimits `json:"limits"`
	TTL             int64              `json:"ttl"` // seconds
	Engine          capabilitiesEngine `json:"engine"`
}

type capabilitiesLimits struct {
	MaxBodySize            int64  `json:"max_body_size"`
	BodySizeExceededAction string `json:"body_size_exceeded_action"`
	MaxHeaderCount         int    `json:"max_header_count"`
	MaxHeaderBytes         int    `json:"max_header_bytes"`
	MaxBodyFrame           int    `json:"max_body_frame"`
	ReadTimeoutMs          int64  `json:"read_timeout_ms"` // 0 means disabled
	MaxReadTimeMs          int64  `json:"max_read_time_ms"`
}

type capabilitiesEngine struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// buildCapabilities must run after the on_load hooks: they can change the body settings.
func (w *Source) buildCapabilities() error {
	bodySettings := w.AppsecRuntime.BodySettings

	// Rounded up: a timeout under 1ms is not a disabled one.
	readTimeout := max(*w.config.BodyReadTimeout, 0) + time.Millisecond - 1

	doc := capabilities{
		RequestFormats:  []string{"csa/1", "http/1"},
		ResponseFormats: []string{"json/1"},
		Limits: capabilitiesLimits{
			MaxBodySize:            bodySettings.EffectiveMaxSize(),
			BodySizeExceededAction: bodySettings.EffectiveAction(),
			MaxHeaderCount:         csa.MaxHeaderCount,
			MaxHeaderBytes:         csa.MaxHeaderBytes,
			MaxBodyFrame:           csa.MaxBodyFrame,
			ReadTimeoutMs:          readTimeout.Milliseconds(),
			MaxReadTimeMs:          envelopeReadTimeout.Milliseconds(),
		},
		TTL:    int64(capabilitiesTTL.Seconds()),
		Engine: capabilitiesEngine{Version: version.String()},
	}

	// Without the name, so identical engines behind a load balancer share the ETag.
	unnamed, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	doc.Engine.Name = w.config.Name

	w.capabilities, err = json.Marshal(doc)
	if err != nil {
		return err
	}

	w.capabilitiesETag = fmt.Sprintf(`"%x"`, sha256.Sum256(unnamed))

	return nil
}

func (w *Source) capabilitiesHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)

		return
	}

	if err := w.checkAuth(r.Context(), r.Header.Get(appsec.APIKeyHeaderName)); err != nil {
		w.logger.Errorf("Unauthorized request from '%s': %s", r.RemoteAddr, err)
		rw.WriteHeader(http.StatusUnauthorized)

		return
	}

	w.writeCapabilities(rw, http.StatusOK)
}

func (w *Source) writeCapabilities(rw http.ResponseWriter, status int) {
	rw.Header().Set("Content-Type", capabilitiesContentType)
	rw.Header().Set("ETag", w.capabilitiesETag)
	rw.WriteHeader(status)

	if _, err := rw.Write(w.capabilities); err != nil {
		w.logger.Errorf("unable to write capabilities: %s", err)
	}
}
