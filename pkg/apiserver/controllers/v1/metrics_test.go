package v1

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/metrics"
)

func newMetricsTestRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	router.HandleMethodNotAllowed = true
	router.Use(PrometheusMiddleware)
	router.GET("/valid", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	return router
}

func TestPrometheusMiddleware(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantRecord bool
	}{
		{
			name:       "matched route is recorded",
			method:     http.MethodGet,
			path:       "/valid",
			wantStatus: http.StatusOK,
			wantRecord: true,
		},
		{
			name:       "unknown path is not recorded",
			method:     http.MethodGet,
			path:       "/does-not-exist",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "unknown method is not recorded",
			method:     http.MethodPost,
			path:       "/valid",
			wantStatus: http.StatusMethodNotAllowed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := newMetricsTestRouter()

			routes := testutil.CollectAndCount(metrics.LapiRouteHits)
			durations := testutil.CollectAndCount(metrics.LapiResponseTime)

			w := httptest.NewRecorder()
			req, err := http.NewRequestWithContext(t.Context(), tt.method, tt.path, http.NoBody)
			require.NoError(t, err)
			router.ServeHTTP(w, req)

			require.Equal(t, tt.wantStatus, w.Code)

			wantRoutes := routes
			wantDurations := durations
			if tt.wantRecord {
				wantRoutes++
				wantDurations++
			}
			assert.Equal(t, wantRoutes, testutil.CollectAndCount(metrics.LapiRouteHits))
			assert.Equal(t, wantDurations, testutil.CollectAndCount(metrics.LapiResponseTime))
		})
	}
}
