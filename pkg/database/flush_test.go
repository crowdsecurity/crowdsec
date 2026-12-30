package database

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/decision"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/meta"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

func registerFlushTestMachine(t *testing.T, ctx context.Context, c *Client, machineID string) {
	t.Helper()

	password := strfmt.Password("password")
	_, err := c.CreateMachine(ctx, &machineID, &password, "127.0.0.1", true, true, types.PasswordAuthType)
	require.NoError(t, err)
}

// makeFlushAlert builds a single alert for the flush tests. When withActiveDecision
// is true the alert carries a decision that stays active for a year, otherwise it
// has no decision at all.
func makeFlushAlert(value string, withActiveDecision bool) *models.Alert {
	now := time.Now().UTC().Format(time.RFC3339)

	scenario := "test/flush"
	scenarioVersion := "0.1"
	scenarioHash := "deadbeef"
	leakSpeed := "10s"
	scope := "Ip"
	simulated := false
	message := "flush test"
	capacity := int32(1)
	eventsCount := int32(1)
	uuid := fmt.Sprintf("uuid-%s-%d", value, time.Now().UnixNano())

	alert := &models.Alert{
		Capacity:        &capacity,
		Scenario:        &scenario,
		ScenarioVersion: &scenarioVersion,
		ScenarioHash:    &scenarioHash,
		Leakspeed:       &leakSpeed,
		Message:         &message,
		EventsCount:     &eventsCount,
		Simulated:       &simulated,
		StartAt:         &now,
		StopAt:          &now,
		UUID:            uuid,
		Source: &models.Source{
			Scope: &scope,
			Value: &value,
			IP:    value,
		},
	}

	if withActiveDecision {
		duration := "8760h"
		decisionType := "ban"
		origin := "test"

		alert.Decisions = []*models.Decision{
			{
				Duration:  &duration,
				Type:      &decisionType,
				Scope:     &scope,
				Value:     &value,
				Origin:    &origin,
				Scenario:  &scenario,
				Simulated: &simulated,
			},
		}
	}

	return alert
}

func remainingAlertValues(t *testing.T, ctx context.Context, c *Client) map[string]bool {
	t.Helper()

	alerts, err := c.Ent.Alert.Query().All(ctx)
	require.NoError(t, err)

	out := make(map[string]bool, len(alerts))
	for _, a := range alerts {
		out[a.SourceValue] = true
	}

	return out
}

// TestFlushAlerts_MaxAgeKeepsActiveDecisions ensures the max_age flush path does
// not delete an alert that still carries an active decision (which would
// cascade-delete the live decision).
func TestFlushAlerts_MaxAgeKeepsActiveDecisions(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	machineID := "flush-test-machine"
	registerFlushTestMachine(t, ctx, c, machineID)

	_, err := c.CreateAlert(ctx, machineID, []*models.Alert{
		makeFlushAlert("1.2.3.4", true),  // active decision -> must survive
		makeFlushAlert("5.6.7.8", false), // no decision -> deletable
	})
	require.NoError(t, err)

	// All alerts are now older than this tiny maxAge, so only the active-decision
	// guard decides what survives.
	time.Sleep(20 * time.Millisecond)

	require.NoError(t, c.FlushAlerts(ctx, 5*time.Millisecond, 0))

	remaining := remainingAlertValues(t, ctx, c)
	require.True(t, remaining["1.2.3.4"], "alert with an active decision must not be flushed by max_age")
	require.False(t, remaining["5.6.7.8"], "alert without a decision should be flushed by max_age")

	// The live decision must still be present.
	decCount, err := c.Ent.Decision.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, decCount, "active decision must not be cascade-deleted")
}

// TestFlushAlerts_MaxItemsKeepsActiveDecisions ensures the max_items flush path
// keeps alerts with active decisions even when they are among the oldest by id.
func TestFlushAlerts_MaxItemsKeepsActiveDecisions(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	machineID := "flush-test-machine"
	registerFlushTestMachine(t, ctx, c, machineID)

	// Created oldest-first. The first alert carries an active decision and is the
	// oldest by id, so a naive max_items prune would delete it (and its decision).
	for i, a := range []*models.Alert{
		makeFlushAlert("10.0.0.1", true),  // oldest, active decision -> must survive
		makeFlushAlert("10.0.0.2", false), // oldest range, deletable
		makeFlushAlert("10.0.0.3", false),
		makeFlushAlert("10.0.0.4", false),
		makeFlushAlert("10.0.0.5", false), // newest
	} {
		_, err := c.CreateAlert(ctx, machineID, []*models.Alert{a})
		require.NoError(t, err, "alert %d", i)
	}

	require.NoError(t, c.FlushAlerts(ctx, 0, 2))

	remaining := remainingAlertValues(t, ctx, c)
	require.True(t, remaining["10.0.0.1"], "alert with an active decision must survive max_items pruning")
	require.False(t, remaining["10.0.0.2"], "oldest alert without a decision should be pruned")

	decCount, err := c.Ent.Decision.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, decCount, "active decision must not be cascade-deleted")
}

// The threshold comes from the highest id, even when the clock went backwards
// and another alert has a later created_at.
func TestFlushAlerts_MaxItemsUsesHighestID(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	now := time.Now().UTC()
	ids := make([]int, 5)

	for i := range ids {
		a, err := c.Ent.Alert.Create().
			SetScenario("test/flush").
			SetCreatedAt(now.Add(-time.Duration(i) * time.Hour)).
			Save(ctx)
		require.NoError(t, err)

		ids[i] = a.ID
	}

	require.NoError(t, c.FlushAlerts(ctx, 0, 2))

	remaining, err := c.Ent.Alert.Query().IDs(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, ids[2:], remaining)
}

func countMetas(t *testing.T, ctx context.Context, c *Client) (total int, orphans int) {
	t.Helper()

	total, err := c.Ent.Meta.Query().Count(ctx)
	require.NoError(t, err)

	orphans, err = c.Ent.Meta.Query().Where(meta.Not(meta.HasOwner())).Count(ctx)
	require.NoError(t, err)

	return total, orphans
}

// A dropped alert must not leave its metas behind: they are inserted before the
// alert row, and only the alert insert links them.
func TestCreateAlert_DroppedAlertLeavesNoMetas(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	machineID := "test-dropped-alert-metas"
	registerFlushTestMachine(t, ctx, c, machineID)

	// the decision value is not a valid address, so the decision is discarded and
	// the alert with it
	dropped := makeFlushAlert("not-an-ip", true)
	dropped.Meta = models.Meta{{Key: "k1", Value: "v1"}, {Key: "k2", Value: "v2"}}

	kept := makeFlushAlert("1.2.3.4", true)
	kept.Meta = models.Meta{{Key: "k1", Value: "v1"}}

	_, err := c.CreateAlert(ctx, machineID, []*models.Alert{dropped, kept})
	require.NoError(t, err)

	alerts, err := c.Ent.Alert.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, alerts)

	total, orphans := countMetas(t, ctx, c)
	require.Equal(t, 1, total)
	require.Zero(t, orphans)
}

func TestFlushOrphans_DeletesOrphanEventsAndDecisions(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	now := time.Now().UTC()

	owner, err := c.Ent.Alert.Create().SetScenario("test/flush").Save(ctx)
	require.NoError(t, err)

	newEvent := func() *ent.EventCreate {
		return c.Ent.Event.Create().SetTime(now).SetSerialized("[]")
	}
	newDecision := func(value string, until time.Time) *ent.DecisionCreate {
		return c.Ent.Decision.Create().SetUntil(until).SetScenario("test/flush").
			SetType("ban").SetScope("Ip").SetValue(value).SetOrigin("test")
	}

	linkedEvent, err := newEvent().SetOwner(owner).Save(ctx)
	require.NoError(t, err)
	require.NoError(t, newEvent().Exec(ctx))

	require.NoError(t, newDecision("linked-expired", now.Add(-time.Hour)).SetOwner(owner).Exec(ctx))
	require.NoError(t, newDecision("orphan-expired", now.Add(-time.Hour)).Exec(ctx))
	require.NoError(t, newDecision("orphan-active", now.Add(time.Hour)).Exec(ctx))

	c.FlushOrphans(ctx)

	events, err := c.Ent.Event.Query().IDs(ctx)
	require.NoError(t, err)
	require.Equal(t, []int{linkedEvent.ID}, events)

	values, err := c.Ent.Decision.Query().Select(decision.FieldValue).Strings(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"linked-expired", "orphan-active"}, values)
}

// Metas orphaned by an older version are reaped, linked ones are not.
func TestFlushOrphans_DeletesOrphanMetas(t *testing.T) {
	tests := []struct {
		name    string
		orphans int
	}{
		{name: "single batch", orphans: 3},
		{name: "several batches", orphans: orphanMetaBatchSize + 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c := getDBClient(t, ctx)

			machineID := "test-orphan-metas"
			registerFlushTestMachine(t, ctx, c, machineID)

			alert := makeFlushAlert("1.2.3.4", true)
			alert.Meta = models.Meta{{Key: "k1", Value: "v1"}}

			_, err := c.CreateAlert(ctx, machineID, []*models.Alert{alert})
			require.NoError(t, err)

			for chunk := range slices.Chunk(make([]struct{}, tc.orphans), 500) {
				builders := make([]*ent.MetaCreate, len(chunk))
				for i := range chunk {
					builders[i] = c.Ent.Meta.Create().SetKey("orphan").SetValue("v")
				}

				_, err := c.Ent.Meta.CreateBulk(builders...).Save(ctx)
				require.NoError(t, err)
			}

			total, orphans := countMetas(t, ctx, c)
			require.Equal(t, tc.orphans+1, total)
			require.Equal(t, tc.orphans, orphans)

			c.FlushOrphans(ctx)

			total, orphans = countMetas(t, ctx, c)
			require.Equal(t, 1, total)
			require.Zero(t, orphans)
		})
	}
}

func resetClientSeries() {
	metrics.LapiMachineHits.Reset()
	metrics.GlobalMachinesLastHeartbeatTimestamp.Reset()
	metrics.LapiBouncerHits.Reset()
	metrics.LapiNilDecisions.Reset()
	metrics.LapiNonNilDecisions.Reset()
}

func TestFlushAgentsAndBouncers_PrunesClientSeries(t *testing.T) {
	vecs := map[string]prometheus.Collector{
		"machine requests": metrics.LapiMachineHits,
		"heartbeat":        metrics.GlobalMachinesLastHeartbeatTimestamp,
		"bouncer requests": metrics.LapiBouncerHits,
		"decisions ko":     metrics.LapiNilDecisions,
		"decisions ok":     metrics.LapiNonNilDecisions,
	}

	tests := []struct {
		name         string
		failLookup   bool
		wantSeries   map[string]int
		wantMachines []string
		wantBouncers []string
	}{
		{
			name:         "series of deleted clients are dropped",
			wantSeries:   map[string]int{"machine requests": 2, "heartbeat": 1, "bouncer requests": 1, "decisions ko": 1, "decisions ok": 1},
			wantMachines: []string{"Kept-Machine", "kept-machine"},
			wantBouncers: []string{"kept-bouncer"},
		},
		{
			name:         "a failed lookup keeps every series",
			failLookup:   true,
			wantSeries:   map[string]int{"machine requests": 3, "heartbeat": 2, "bouncer requests": 2, "decisions ko": 2, "decisions ok": 2},
			wantMachines: []string{"Kept-Machine", "deleted-heartbeat", "deleted-machine", "kept-machine"},
			wantBouncers: []string{"deleted-bouncer", "deleted-ko", "deleted-ok", "kept-bouncer"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c := getDBClient(t, ctx)

			registerFlushTestMachine(t, ctx, c, "Kept-Machine")

			_, err := c.CreateBouncer(ctx, "kept-bouncer", "127.0.0.1", "apikey", types.ApiKeyAuthType, false)
			require.NoError(t, err)

			resetClientSeries()
			t.Cleanup(resetClientSeries)

			// each deleted client has a series in one vec only, so a vec the cleanup misses shows up
			metrics.LapiMachineHits.WithLabelValues("kept-machine", "/v1/heartbeat", "GET").Inc()
			metrics.LapiMachineHits.WithLabelValues("Kept-Machine", "/v1/heartbeat", "GET").Inc()
			metrics.LapiMachineHits.WithLabelValues("deleted-machine", "/v1/heartbeat", "GET").Inc()
			metrics.GlobalMachinesLastHeartbeatTimestamp.WithLabelValues("kept-machine").SetToCurrentTime()
			metrics.GlobalMachinesLastHeartbeatTimestamp.WithLabelValues("deleted-heartbeat").SetToCurrentTime()
			metrics.LapiBouncerHits.WithLabelValues("kept-bouncer", "/v1/decisions", "GET").Inc()
			metrics.LapiBouncerHits.WithLabelValues("deleted-bouncer", "/v1/decisions", "GET").Inc()
			metrics.LapiNilDecisions.WithLabelValues("kept-bouncer").Inc()
			metrics.LapiNilDecisions.WithLabelValues("deleted-ko").Inc()
			metrics.LapiNonNilDecisions.WithLabelValues("kept-bouncer").Inc()
			metrics.LapiNonNilDecisions.WithLabelValues("deleted-ok").Inc()

			flushCtx := ctx
			if tc.failLookup {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				flushCtx = canceled
			}

			require.NoError(t, c.FlushAgentsAndBouncers(flushCtx, nil, nil))

			for name, vec := range vecs {
				require.Equal(t, tc.wantSeries[name], testutil.CollectAndCount(vec), name)
			}

			require.Equal(t, tc.wantMachines, metrics.MachineIDsWithSeries())
			require.Equal(t, tc.wantBouncers, metrics.BouncerNamesWithSeries())
		})
	}
}
