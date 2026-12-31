package apiserver

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/machine"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/metric"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/schema"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

const usageMetricsURL = "http://api.crowdsec.net/api/usage-metrics"

// usageMetricsPayload is a stored row: one window, padded to roughly size bytes.
func usageMetricsPayload(name string, size int) string {
	build := func(source string) string {
		return fmt.Sprintf(
			`{"metrics":[{"meta":{"utc_now_timestamp":42,"window_size_seconds":42},"items":[{"name":"read","unit":"line","value":42,"labels":{"source":%q}}]}]}`,
			source)
	}

	if padding := size - len(build(name)); padding > 0 {
		name += strings.Repeat("a", padding)
	}

	return build(name)
}

func addMachine(t *testing.T, ctx context.Context, api *apic, machineID string) {
	t.Helper()

	api.dbClient.Ent.Machine.Create().
		SetMachineId(machineID).
		SetPassword(testPassword.String()).
		SetIpAddress("1.2.3.4").
		SetScenarios("crowdsecurity/test").
		SetLastPush(time.Time{}).
		SetUpdatedAt(time.Time{}).
		ExecX(ctx)
}

func addBouncer(t *testing.T, ctx context.Context, api *apic, name string) {
	t.Helper()

	api.dbClient.Ent.Bouncer.Create().
		SetIPAddress("1.2.3.6").
		SetName(name).
		SetAPIKey("foobar").
		SetRevoked(false).
		SetLastPull(time.Time{}).
		ExecX(ctx)
}

func addMetrics(t *testing.T, ctx context.Context, api *apic, generatedType metric.GeneratedType, generatedBy string, receivedAt time.Time, payloads ...string) []int {
	t.Helper()

	ids := make([]int, 0, len(payloads))

	for _, payload := range payloads {
		row := api.dbClient.Ent.Metric.Create().
			SetGeneratedType(generatedType).
			SetGeneratedBy(generatedBy).
			SetReceivedAt(receivedAt).
			SetPayload(payload).
			SaveX(ctx)
		ids = append(ids, row.ID)
	}

	return ids
}

func pendingMetrics(t *testing.T, ctx context.Context, api *apic) []*ent.Metric {
	t.Helper()

	pending, err := api.dbClient.GetUnsentMetrics(ctx, 0, 1000)
	require.NoError(t, err)

	return pending
}

// mockCAPI answers every push with status and records what was sent.
func mockCAPI(t *testing.T, api *apic, status int) *[]*models.AllMetrics {
	t.Helper()

	sent := &[]*models.AllMetrics{}

	httpmock.RegisterResponder("POST", usageMetricsURL, func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		require.NoError(t, err)

		if req.Header.Get("Content-Encoding") == "gzip" {
			reader, err := gzip.NewReader(bytes.NewReader(body))
			require.NoError(t, err)

			body, err = io.ReadAll(reader)
			require.NoError(t, err)
		}

		received := &models.AllMetrics{}
		require.NoError(t, json.Unmarshal(body, received))

		*sent = append(*sent, received)

		return httpmock.NewBytesResponse(status, []byte("{}")), nil
	})

	apiURL, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	apiClient, err := apiclient.NewDefaultClient(apiURL, "/api", "", nil)
	require.NoError(t, err)

	api.apiClient = apiClient

	return sent
}

func windowCount(sent []*models.AllMetrics) int {
	count := 0

	for _, met := range sent {
		for _, lp := range met.LogProcessors {
			count += len(lp.Metrics)
		}

		for _, rc := range met.RemediationComponents {
			count += len(rc.Metrics)
		}
	}

	return count
}

func TestAPICNextUsageMetricsBatch(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)

	addMachine(t, ctx, api, "lp1")
	addBouncer(t, ctx, api, "rc1")

	// lp1, then rc1, then a machine that no longer exists
	lpIDs := addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(),
		usageMetricsPayload("a", 1024),
		usageMetricsPayload("b", 1024),
		usageMetricsPayload("c", 1024),
		usageMetricsPayload("d", 1024),
	)
	rcIDs := addMetrics(t, ctx, api, metric.GeneratedTypeRC, "rc1", time.Now().UTC(), usageMetricsPayload("e", 1024))
	goneIDs := addMetrics(t, ctx, api, metric.GeneratedTypeLP, "deleted", time.Now().UTC(), usageMetricsPayload("f", 1024))

	lps := map[string]*ent.Machine{"lp1": api.dbClient.Ent.Machine.Query().OnlyX(ctx)}
	rcs := map[string]*ent.Bouncer{"rc1": api.dbClient.Ent.Bouncer.Query().OnlyX(ctx)}

	api.usageMetricsBatchBytes = 2500

	batch, err := api.nextUsageMetricsBatch(ctx, 0, lps, rcs)
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Equal(t, lpIDs[:2], batch.ids, "the byte budget cuts the batch short")
	require.Equal(t, lpIDs[1], batch.lastID)
	require.Len(t, batch.metrics.LogProcessors, 1, "rows of the same source are folded into one entry")
	require.Len(t, batch.metrics.LogProcessors[0].Metrics, 2)
	require.Empty(t, batch.metrics.RemediationComponents)

	batch, err = api.nextUsageMetricsBatch(ctx, batch.lastID, lps, rcs)
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Equal(t, lpIDs[2:], batch.ids, "the cursor picks up where the previous batch stopped")

	batch, err = api.nextUsageMetricsBatch(ctx, batch.lastID, lps, rcs)
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Equal(t, append(rcIDs, goneIDs...), batch.ids,
		"rows of a deleted source are settled even though nothing carries them")
	require.Len(t, batch.metrics.RemediationComponents, 1)
	require.Empty(t, batch.metrics.LogProcessors)

	batch, err = api.nextUsageMetricsBatch(ctx, batch.lastID, lps, rcs)
	require.NoError(t, err)
	require.Nil(t, batch, "a nil batch means the backlog is drained")
}

func TestAPICNextUsageMetricsBatchOversizedRow(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)

	addMachine(t, ctx, api, "lp1")

	ids := addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(),
		usageMetricsPayload("a", 8192),
		usageMetricsPayload("b", 128),
	)

	api.usageMetricsBatchBytes = 1024

	// must go out on its own, or it blocks everything behind it
	batch, err := api.nextUsageMetricsBatch(ctx, 0, map[string]*ent.Machine{"lp1": api.dbClient.Ent.Machine.Query().OnlyX(ctx)}, nil)
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Equal(t, ids[:1], batch.ids)

	batch, err = api.nextUsageMetricsBatch(ctx, batch.lastID, map[string]*ent.Machine{"lp1": api.dbClient.Ent.Machine.Query().OnlyX(ctx)}, nil)
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Equal(t, ids[1:], batch.ids)
}

func TestAPICNextUsageMetricsBatchUnparseable(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)

	addMachine(t, ctx, api, "lp1")

	ids := addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(), "not json")

	batch, err := api.nextUsageMetricsBatch(ctx, 0, map[string]*ent.Machine{"lp1": api.dbClient.Ent.Machine.Query().OnlyX(ctx)}, nil)
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Equal(t, ids, batch.ids, "a row we cannot parse is settled, not retried forever")
	require.Empty(t, batch.metrics.LogProcessors)
}

func TestAPICPushUsageMetrics(t *testing.T) {
	ctx := t.Context()

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	t.Run("a backlog over the budget goes out in several requests", func(t *testing.T) {
		api := getAPIC(t, ctx)
		sent := mockCAPI(t, api, http.StatusOK)

		addMachine(t, ctx, api, "lp1")
		addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(),
			usageMetricsPayload("a", 1024),
			usageMetricsPayload("b", 1024),
			usageMetricsPayload("c", 1024),
			usageMetricsPayload("d", 1024),
			usageMetricsPayload("e", 1024),
			usageMetricsPayload("f", 1024),
		)

		api.usageMetricsBatchBytes = 2500

		httpmock.ZeroCallCounters()
		api.pushUsageMetrics(ctx)

		require.Greater(t, httpmock.GetCallCountInfo()["POST "+usageMetricsURL], 1)
		require.Equal(t, 6, windowCount(*sent), "every window is sent exactly once")
		require.Empty(t, pendingMetrics(t, ctx, api))
		require.NotNil(t, (*sent)[0].Lapi, "the lapi block rides on the first request")
		require.Nil(t, (*sent)[1].Lapi)
	})

	t.Run("nothing pending still reports the lapi", func(t *testing.T) {
		api := getAPIC(t, ctx)
		sent := mockCAPI(t, api, http.StatusOK)

		httpmock.ZeroCallCounters()
		api.pushUsageMetrics(ctx)

		require.Equal(t, 1, httpmock.GetCallCountInfo()["POST "+usageMetricsURL])
		require.Len(t, *sent, 1)
		require.NotNil(t, (*sent)[0].Lapi)
		require.Empty(t, (*sent)[0].LogProcessors)
	})

	t.Run("features are forwarded", func(t *testing.T) {
		api := getAPIC(t, ctx)
		api.features = []string{"capi", "lapi", "papi"}
		sent := mockCAPI(t, api, http.StatusOK)

		addMachine(t, ctx, api, "lp1")
		addMachine(t, ctx, api, "lp2")
		api.dbClient.Ent.Machine.Update().Where(machine.MachineIdEQ("lp1")).SetFeatures([]string{"log_processor", "waf"}).ExecX(ctx)
		addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(), usageMetricsPayload("a", 128))
		addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp2", time.Now().UTC(), usageMetricsPayload("b", 128))

		api.pushUsageMetrics(ctx)

		require.Len(t, *sent, 1)
		require.Equal(t, []string{"capi", "lapi", "papi"}, (*sent)[0].Lapi.Features)
		require.Len(t, (*sent)[0].LogProcessors, 2)
		require.Equal(t, []string{"log_processor", "waf"}, (*sent)[0].LogProcessors[0].Features)
		// lp2 predates features: an empty list, not null
		require.NotNil(t, (*sent)[0].LogProcessors[1].Features)
		require.Empty(t, (*sent)[0].LogProcessors[1].Features)
	})

	t.Run("a refused batch is dropped instead of growing forever", func(t *testing.T) {
		api := getAPIC(t, ctx)
		mockCAPI(t, api, http.StatusUnsupportedMediaType)

		addMachine(t, ctx, api, "lp1")
		addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(),
			usageMetricsPayload("a", 1024),
			usageMetricsPayload("b", 1024),
			usageMetricsPayload("c", 1024),
			usageMetricsPayload("d", 1024),
		)

		api.usageMetricsBatchBytes = 2500

		httpmock.ZeroCallCounters()
		api.pushUsageMetrics(ctx)

		require.Empty(t, pendingMetrics(t, ctx, api), "refused metrics are settled, not queued again")

		// the next run has nothing left to resend
		calls := httpmock.GetCallCountInfo()["POST "+usageMetricsURL]

		api.pushUsageMetrics(ctx)
		require.Equal(t, calls+1, httpmock.GetCallCountInfo()["POST "+usageMetricsURL])
	})

	t.Run("a retryable failure leaves the backlog alone", func(t *testing.T) {
		for _, status := range []int{http.StatusInternalServerError, http.StatusTooManyRequests, http.StatusUnauthorized} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				api := getAPIC(t, ctx)
				failed := mockCAPI(t, api, status)

				addMachine(t, ctx, api, "lp1")
				ids := addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(),
					usageMetricsPayload("a", 1024),
					usageMetricsPayload("b", 1024),
					usageMetricsPayload("c", 1024),
					usageMetricsPayload("d", 1024),
				)

				api.usageMetricsBatchBytes = 2500

				httpmock.ZeroCallCounters()
				api.pushUsageMetrics(ctx)

				require.Equal(t, 1, httpmock.GetCallCountInfo()["POST "+usageMetricsURL], "the drain stops at the first failure")
				require.False(t, (*failed)[0].LastInBatch, "an interrupted push never claims to be complete")
				require.Len(t, pendingMetrics(t, ctx, api), len(ids))

				// once the CAPI is back, the whole backlog goes out
				sent := mockCAPI(t, api, http.StatusOK)
				api.pushUsageMetrics(ctx)

				require.Equal(t, 4, windowCount(*sent))
				require.Empty(t, pendingMetrics(t, ctx, api))
			})
		}
	})

	t.Run("metrics too old to be worth pushing are given up on", func(t *testing.T) {
		api := getAPIC(t, ctx)
		sent := mockCAPI(t, api, http.StatusOK)

		addMachine(t, ctx, api, "lp1")
		addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC().Add(-2*usageMetricsMaxAge),
			usageMetricsPayload("old", 1024))
		addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(),
			usageMetricsPayload("fresh", 1024))

		httpmock.ZeroCallCounters()
		api.pushUsageMetrics(ctx)

		require.Equal(t, 1, windowCount(*sent), "only the fresh window is sent")
		require.Empty(t, pendingMetrics(t, ctx, api), "the stale one stops being pending")
	})
}

func TestUsageMetricsBatchRefused(t *testing.T) {
	tests := []struct {
		code    int
		refused bool
	}{
		{http.StatusOK, false},
		{http.StatusBadRequest, true},
		{http.StatusRequestEntityTooLarge, true},
		{http.StatusUnsupportedMediaType, true},
		{http.StatusUnprocessableEntity, true},
		{http.StatusUnauthorized, false},
		{http.StatusForbidden, false},
		{http.StatusNotFound, false},
		{http.StatusRequestTimeout, false},
		{http.StatusTooManyRequests, false},
		{http.StatusInternalServerError, false},
		{http.StatusBadGateway, false},
		{http.StatusServiceUnavailable, false},
	}

	for _, tc := range tests {
		t.Run(http.StatusText(tc.code), func(t *testing.T) {
			require.Equal(t, tc.refused, usageMetricsBatchRefused(tc.code))
		})
	}
}

func TestAPICSendUsageMetrics(t *testing.T) {
	ctx := t.Context()

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	tests := []struct {
		name string
		// done after the startup push; nil: nothing changes
		change       func(*apic)
		wantPush     bool
		wantInterval time.Duration
	}{
		{"nothing changes", nil, false, usageMetricsIntervalUnenrolled},
		{"a machine is added", func(api *apic) { addMachine(t, ctx, api, "new") }, true, usageMetricsIntervalUnenrolled},
		{"a bouncer is added", func(api *apic) { addBouncer(t, ctx, api, "new") }, false, usageMetricsIntervalUnenrolled},
		{"the instance is enrolled", func(api *apic) {
			api.tokenMu.Lock()
			api.enrolled = true
			api.tokenMu.Unlock()
		}, true, usageMetricsInterval},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := getAPIC(t, ctx)
			mockCAPI(t, api, http.StatusOK)
			addMachine(t, ctx, api, "lp1")

			// as NewAPIC sets them for an unenrolled instance: only the triggers can send
			// before the regular schedule
			api.usageMetricsIntervalFirst = usageMetricsIntervalUnenrolled
			api.usageMetricsInterval = usageMetricsIntervalUnenrolled
			api.usageMetricsCheckInterval = 10 * time.Millisecond

			httpmock.ZeroCallCounters()

			calls := func() int { return httpmock.GetCallCountInfo()["POST "+usageMetricsURL] }

			api.metricsTomb.Go(func() error {
				api.SendUsageMetrics(ctx)
				return nil
			})

			stop := func() {
				api.metricsTomb.Kill(nil)
				require.NoError(t, api.metricsTomb.Wait())
			}

			require.Eventually(t, func() bool { return calls() == 1 }, time.Second, 5*time.Millisecond,
				"usage metrics are sent at startup")

			if tc.change != nil {
				tc.change(api)
			}

			if tc.wantPush {
				require.Eventually(t, func() bool { return calls() == 2 }, time.Second, 5*time.Millisecond)
			} else {
				require.Never(t, func() bool { return calls() > 1 }, 100*time.Millisecond, 5*time.Millisecond)
			}

			stop()
			require.Equal(t, tc.wantInterval, api.usageMetricsInterval)
		})
	}
}

func TestNewAPICUsageMetricsIntervals(t *testing.T) {
	ctx := t.Context()

	tests := []struct {
		name     string
		token    string
		firstMin time.Duration
		firstMax time.Duration
		interval time.Duration
	}{
		{"not enrolled", testJWT(t, jwt.MapClaims{"id": "machine"}), 11 * time.Hour, 13 * time.Hour, 12 * time.Hour},
		{"enrolled", testJWT(t, jwt.MapClaims{"id": "machine", "organization_id": "org"}), 15 * time.Minute, 45 * time.Minute, 30 * time.Minute},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			httpmock.Activate()
			defer httpmock.DeactivateAndReset()

			httpmock.RegisterResponder("POST", "http://foobar/v3/watchers/login", httpmock.NewBytesResponder(
				200, jsonMarshalX(models.WatcherAuthResponse{
					Code:   200,
					Expire: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
					Token:  tc.token,
				}),
			))

			api, err := NewAPIC(ctx, &csconfig.OnlineApiClientCfg{
				Credentials: &csconfig.ApiCredentialsCfg{URL: "http://foobar/", Login: "foo", Password: "bar"},
				Sharing:     new(true),
				PullConfig:  csconfig.CapiPullConfig{Community: new(true), Blocklists: new(true)},
			}, getDBClient(t, ctx), LoadTestConfig(t).API.Server.ConsoleConfig, nil)
			require.NoError(t, err)

			require.GreaterOrEqual(t, api.usageMetricsIntervalFirst, tc.firstMin)
			require.LessOrEqual(t, api.usageMetricsIntervalFirst, tc.firstMax)
			require.Equal(t, tc.interval, api.usageMetricsInterval)
			require.Equal(t, int64(tc.interval.Seconds()), *api.lapiMetrics().Metrics[0].Meta.WindowSizeSeconds)
		})
	}
}

func TestAPICPushUsageMetricsAllSources(t *testing.T) {
	ctx := t.Context()

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	tests := []struct {
		name   string
		budget int
		setup  func(*apic)
		// windows reported per source, each source must be reported exactly once
		wantLPs      map[string]int
		wantRCs      map[string]int
		wantRequests int
		// log processors in the first request
		wantFirstLPs []string
	}{
		{
			name:   "sources without metrics ride along with the metrics",
			budget: usageMetricsBatchBytes,
			setup: func(api *apic) {
				addMachine(t, ctx, api, "lp1")
				addMachine(t, ctx, api, "lp2")
				addBouncer(t, ctx, api, "rc1")
				addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(), usageMetricsPayload("a", 128))
			},
			wantLPs:      map[string]int{"lp1": 1, "lp2": 0},
			wantRCs:      map[string]int{"rc1": 0},
			wantRequests: 1,
			wantFirstLPs: []string{"lp1", "lp2"},
		},
		{
			name: "the last batch takes what fits, the rest follows",
			// a machine envelope is ~200 bytes, a row ~150: room for the row and two envelopes
			budget: 600,
			setup: func(api *apic) {
				for _, name := range []string{"lp1", "lp2", "lp3", "lp4"} {
					addMachine(t, ctx, api, name)
				}

				addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp3", time.Now().UTC(), usageMetricsPayload("a", 64))
			},
			wantLPs:      map[string]int{"lp1": 0, "lp2": 0, "lp3": 1, "lp4": 0},
			wantRCs:      map[string]int{},
			wantRequests: 2,
			wantFirstLPs: []string{"lp3", "lp1"},
		},
		{
			name:   "nothing pending at all",
			budget: usageMetricsBatchBytes,
			setup: func(api *apic) {
				addMachine(t, ctx, api, "lp1")
				addBouncer(t, ctx, api, "rc1")
			},
			wantLPs:      map[string]int{"lp1": 0},
			wantRCs:      map[string]int{"rc1": 0},
			wantRequests: 1,
			wantFirstLPs: []string{"lp1"},
		},
		{
			name: "sources over the budget go out in several requests",
			// two machine envelopes per request
			budget: 500,
			setup: func(api *apic) {
				for _, name := range []string{"lp1", "lp2", "lp3", "lp4", "lp5"} {
					addMachine(t, ctx, api, name)
				}

				addBouncer(t, ctx, api, "rc1")
				addBouncer(t, ctx, api, "rc2")
			},
			wantLPs:      map[string]int{"lp1": 0, "lp2": 0, "lp3": 0, "lp4": 0, "lp5": 0},
			wantRCs:      map[string]int{"rc1": 0, "rc2": 0},
			wantRequests: 3,
			wantFirstLPs: []string{"lp1", "lp2"},
		},
		{
			name:   "rows filling a batch exactly end the push there",
			budget: usageMetricsBatchBytes,
			setup: func(api *apic) {
				addMachine(t, ctx, api, "lp1")

				payloads := make([]string, usageMetricsBatchRows)
				for i := range payloads {
					payloads[i] = usageMetricsPayload(strconv.Itoa(i), 0)
				}

				addMetrics(t, ctx, api, metric.GeneratedTypeLP, "lp1", time.Now().UTC(), payloads...)
			},
			wantLPs:      map[string]int{"lp1": usageMetricsBatchRows},
			wantRCs:      map[string]int{},
			wantRequests: 1,
			wantFirstLPs: []string{"lp1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := getAPIC(t, ctx)
			sent := mockCAPI(t, api, http.StatusOK)

			tc.setup(api)

			api.usageMetricsBatchBytes = tc.budget

			api.pushUsageMetrics(ctx)

			require.Len(t, *sent, tc.wantRequests)
			require.NotNil(t, (*sent)[0].Lapi)

			firstLPs := []string{}
			for _, lp := range (*sent)[0].LogProcessors {
				firstLPs = append(firstLPs, lp.Name)
			}

			require.Equal(t, tc.wantFirstLPs, firstLPs)

			gotLPs := map[string]int{}
			gotRCs := map[string]int{}

			for i, met := range *sent {
				if i > 0 {
					require.Nil(t, met.Lapi, "the lapi block is sent once")
				}

				require.NotZero(t, met.BatchID)
				require.Equal(t, (*sent)[0].BatchID, met.BatchID, "one batch id per push")
				require.Equal(t, i == len(*sent)-1, met.LastInBatch, "only the last request closes the batch")

				for _, lp := range met.LogProcessors {
					require.NotContains(t, gotLPs, lp.Name, "reported twice")
					require.NotNil(t, lp.Metrics, "an empty list, not null")
					gotLPs[lp.Name] = len(lp.Metrics)
				}

				for _, rc := range met.RemediationComponents {
					require.NotContains(t, gotRCs, rc.Name, "reported twice")
					require.NotNil(t, rc.Metrics, "an empty list, not null")
					gotRCs[rc.Name] = len(rc.Metrics)
				}
			}

			require.Equal(t, tc.wantLPs, gotLPs)
			require.Equal(t, tc.wantRCs, gotRCs)
		})
	}
}

func TestAPICPushUsageMetricsHubItems(t *testing.T) {
	ctx := t.Context()

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	setHubState := func(api *apic, version string) {
		api.dbClient.Ent.Machine.Update().Where(machine.MachineIdEQ("lp1")).SetHubstate(map[string][]schema.ItemState{
			"parsers": {{Name: "crowdsecurity/sshd-logs", Status: "official", Version: version}},
		}).ExecX(ctx)
	}

	tests := []struct {
		name string
		// CAPI answer to the first push
		firstStatus int
		// done between the two pushes
		between func(*apic)
		wantHub bool
	}{
		{"unchanged", http.StatusOK, nil, false},
		{"changed", http.StatusOK, func(api *apic) { setHubState(api, "0.2") }, true},
		{"refresh period over", http.StatusOK, func(api *apic) {
			sent := api.hubStates["lp1"]
			sent.at = sent.at.Add(-hubStateRefresh)
			api.hubStates["lp1"] = sent
		}, true},
		{"first push refused", http.StatusUnsupportedMediaType, nil, true},
		{"first push failed", http.StatusInternalServerError, nil, true},
		{"log processor deleted and added again", http.StatusOK, func(api *apic) {
			api.dbClient.Ent.Machine.Delete().ExecX(ctx)
			api.pushUsageMetrics(ctx)
			addMachine(t, ctx, api, "lp1")
			setHubState(api, "0.1")
		}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := getAPIC(t, ctx)
			addMachine(t, ctx, api, "lp1")
			setHubState(api, "0.1")

			sent := mockCAPI(t, api, tc.firstStatus)
			api.pushUsageMetrics(ctx)
			require.NotNil(t, (*sent)[0].LogProcessors[0].HubItems, "the first push carries the hub state")

			if tc.between != nil {
				tc.between(api)
			}

			sent = mockCAPI(t, api, http.StatusOK)
			api.pushUsageMetrics(ctx)

			require.Len(t, *sent, 1)
			require.Len(t, (*sent)[0].LogProcessors, 1)

			lp := (*sent)[0].LogProcessors[0]
			if !tc.wantHub {
				require.Nil(t, lp.HubItems)
				return
			}

			require.NotNil(t, lp.HubItems)
			require.NotEmpty(t, lp.HubItems["parsers"])
		})
	}
}
