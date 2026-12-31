package database

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

func TestUpdateCommunityBlocklistPartialUpdate(t *testing.T) {
	ctx := t.Context()
	ts := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	dec := func(value, typ, duration string) *models.Decision {
		return &models.Decision{
			Origin: new(types.CAPIOrigin), Scenario: new("crowdsecurity/ssh-bf"), Scope: new("Ip"),
			Type: new(typ), Value: new(value), Duration: new(duration),
		}
	}

	newAlert := func(at time.Time, decisions ...*models.Decision) *models.Alert {
		return &models.Alert{
			Scenario: new("update : +0/-0 IPs"), Message: new(""), EventsCount: new(int32(0)),
			StartAt: new(at.Format(time.RFC3339)), StopAt: new(at.Format(time.RFC3339)),
			Source:   &models.Source{Scope: new(types.CommunityBlocklistPullSourceScope), Value: new("")},
			Capacity: new(int32(0)), Leakspeed: new(""), Simulated: new(false),
			ScenarioVersion: new(""), ScenarioHash: new(""), Decisions: decisions,
		}
	}

	a := dec("10.0.0.1", "ban", "24h")
	b := dec("10.0.0.2", "ban", "24h")
	c := dec("10.0.0.3", "ban", "24h")
	d := dec("10.0.0.4", "ban", "24h")
	e := dec("10.0.0.5", "ban", "24h")
	shortA := dec("10.0.0.1", "ban", "3h")
	expiredA := dec("10.0.0.1", "ban", "1h")
	captchaA := dec("10.0.0.1", "captcha", "24h")

	tests := []struct {
		name                                 string
		first, second                        []*models.Decision
		advance                              time.Duration
		wantInserted, wantDeleted, wantTotal int
		wantKept, wantAdded                  []string
		wantRefreshed, wantRemoved           []string
	}{
		{
			name: "unchanged list is not rewritten", first: []*models.Decision{a, b}, second: []*models.Decision{a, b},
			advance: time.Hour, wantTotal: 2, wantKept: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			name: "only new entries are inserted", first: []*models.Decision{a, b, c}, second: []*models.Decision{a, b, c, d, e},
			advance: time.Hour, wantInserted: 2, wantTotal: 5,
			wantKept: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, wantAdded: []string{"10.0.0.4", "10.0.0.5"},
		},
		{
			name: "removed entries are left to expire", first: []*models.Decision{a, b, c}, second: []*models.Decision{a, b},
			advance: time.Hour, wantTotal: 3, wantKept: []string{"10.0.0.1", "10.0.0.2"}, wantRemoved: []string{"10.0.0.3"},
		},
		{
			name: "short lifetime decisions are refreshed", first: []*models.Decision{shortA, b}, second: []*models.Decision{a, b, c},
			advance: time.Hour, wantInserted: 2, wantDeleted: 1, wantTotal: 3,
			wantKept: []string{"10.0.0.2"}, wantRefreshed: []string{"10.0.0.1"}, wantAdded: []string{"10.0.0.3"},
		},
		{
			name: "expired entries are refreshed", first: []*models.Decision{expiredA}, second: []*models.Decision{a},
			advance: 3 * time.Hour, wantInserted: 1, wantDeleted: 1, wantTotal: 1, wantRefreshed: []string{"10.0.0.1"},
		},
		{
			name: "a decision with another type is replaced", first: []*models.Decision{a}, second: []*models.Decision{captchaA},
			advance: time.Hour, wantInserted: 1, wantDeleted: 1, wantTotal: 1, wantRefreshed: []string{"10.0.0.1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := getDBClient(t, ctx)

			firstAlertID, inserted, deleted, err := c.UpdateCommunityBlocklist(ctx, newAlert(ts, tc.first...))
			require.NoError(t, err)
			require.Equal(t, len(tc.first), inserted)
			require.Zero(t, deleted)

			before := decisionsByValue(t, ctx, c)
			require.Len(t, before, len(tc.first))

			for value, d := range before {
				require.Equal(t, firstAlertID, d.AlertDecisions, "value %s", value)
			}

			ts2 := ts.Add(tc.advance)
			secondAlertID, inserted, deleted, err := c.UpdateCommunityBlocklist(ctx, newAlert(ts2, tc.second...))
			require.NoError(t, err)
			require.Equal(t, tc.wantInserted, inserted)
			require.Equal(t, tc.wantDeleted, deleted)
			require.NotZero(t, secondAlertID)

			after := decisionsByValue(t, ctx, c)
			require.Len(t, after, tc.wantTotal)

			for _, value := range tc.wantKept {
				require.Equal(t, before[value].ID, after[value].ID, "value %s must not be reinserted", value)
				require.Equal(t, *before[value].Until, *after[value].Until, "value %s expiry must not change", value)
				require.Equal(t, firstAlertID, after[value].AlertDecisions, "value %s must stay on its original alert", value)
			}

			for _, value := range tc.wantRemoved {
				require.Equal(t, before[value].ID, after[value].ID, "removed value %s must not be deleted", value)
				require.Equal(t, *before[value].Until, *after[value].Until)
				require.Equal(t, firstAlertID, after[value].AlertDecisions)
			}

			for _, value := range tc.wantRefreshed {
				require.NotEqual(t, before[value].ID, after[value].ID, "value %s must be reinserted", value)
				require.Equal(t, secondAlertID, after[value].AlertDecisions)
				require.True(t, after[value].Until.Equal(ts2.Add(durationOf(t, tc.second, value))), "value %s expiry", value)
			}

			for _, value := range tc.wantAdded {
				require.NotContains(t, before, value)
				require.Equal(t, secondAlertID, after[value].AlertDecisions)
				require.True(t, after[value].Until.Equal(ts2.Add(durationOf(t, tc.second, value))), "value %s expiry", value)
			}
		})
	}
}

func decisionsByValue(t *testing.T, ctx context.Context, c *Client) map[string]*ent.Decision {
	t.Helper()

	decisions, err := c.Ent.Decision.Query().All(ctx)
	require.NoError(t, err)

	byValue := make(map[string]*ent.Decision, len(decisions))

	for _, d := range decisions {
		byValue[d.Value] = d
	}

	return byValue
}

func durationOf(t *testing.T, decisions []*models.Decision, value string) time.Duration {
	t.Helper()

	for _, d := range decisions {
		if *d.Value == value {
			duration, err := time.ParseDuration(*d.Duration)
			require.NoError(t, err)

			return duration
		}
	}

	t.Fatalf("decision %s not found", value)

	return 0
}
