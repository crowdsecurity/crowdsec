package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func TestLatestDecisionID(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	latest, err := c.LatestDecisionID(ctx)
	require.NoError(t, err)
	require.Zero(t, latest, "empty table has no cursor")

	var lastID int

	for range 3 {
		d, err := c.Ent.Decision.Create().
			SetUntil(time.Now().UTC().Add(time.Hour)).
			SetScenario("test").
			SetType("ban").
			SetScope("Ip").
			SetValue("1.2.3.4").
			SetOrigin("test").
			Save(ctx)
		require.NoError(t, err)

		lastID = d.ID
	}

	latest, err = c.LatestDecisionID(ctx)
	require.NoError(t, err)
	require.Equal(t, lastID, latest)

	// deleting the newest rows rewinds the cursor, but ids are never reused
	_, err = c.Ent.Decision.Delete().Exec(ctx)
	require.NoError(t, err)

	latest, err = c.LatestDecisionID(ctx)
	require.NoError(t, err)
	require.Zero(t, latest)

	d, err := c.Ent.Decision.Create().
		SetUntil(time.Now().UTC().Add(time.Hour)).
		SetScenario("test").
		SetType("ban").
		SetScope("Ip").
		SetValue("1.2.3.5").
		SetOrigin("test").
		Save(ctx)
	require.NoError(t, err)
	require.Greater(t, d.ID, lastID, "decision ids must keep climbing across deletes")
}

func TestQueryDecisionCountByScenario(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, c *Client)
		wantRows int
		want     map[string]int // machine -> decision count
	}{
		{
			name: "groups by machine and keeps decisions without one",
			setup: func(t *testing.T, c *Client) {
				t.Helper()
				ctx := t.Context()

				registerFlushTestMachine(t, ctx, c, "machine-a")
				registerFlushTestMachine(t, ctx, c, "machine-b")

				for machine, value := range map[string]string{"machine-a": "1.2.3.4", "machine-b": "5.6.7.8", "": "9.9.9.9"} {
					_, err := c.CreateAlert(ctx, machine, []*models.Alert{makeFlushAlert(value, true)})
					require.NoError(t, err)
				}
			},
			wantRows: 3,
			want:     map[string]int{"machine-a": 1, "machine-b": 1, "": 1},
		},
		{
			name: "folds the alerts of one machine into a single row",
			setup: func(t *testing.T, c *Client) {
				t.Helper()
				ctx := t.Context()

				registerFlushTestMachine(t, ctx, c, "machine-a")

				for _, value := range []string{"1.2.3.4", "5.6.7.8"} {
					_, err := c.CreateAlert(ctx, "machine-a", []*models.Alert{makeFlushAlert(value, true)})
					require.NoError(t, err)
				}
			},
			wantRows: 1,
			want:     map[string]int{"machine-a": 2},
		},
		{
			name: "ignores expired decisions",
			setup: func(t *testing.T, c *Client) {
				t.Helper()
				ctx := t.Context()

				registerFlushTestMachine(t, ctx, c, "machine-a")

				_, err := c.CreateAlert(ctx, "machine-a", []*models.Alert{makeFlushAlert("1.2.3.4", true)})
				require.NoError(t, err)

				_, err = c.Ent.Decision.Update().SetUntil(time.Now().UTC().Add(-time.Hour)).Save(ctx)
				require.NoError(t, err)
			},
			wantRows: 0,
			want:     map[string]int{},
		},
		{
			name: "ignores simulated decisions",
			setup: func(t *testing.T, c *Client) {
				t.Helper()
				ctx := t.Context()

				registerFlushTestMachine(t, ctx, c, "machine-a")

				alert := makeFlushAlert("1.2.3.4", true)
				*alert.Simulated = true

				_, err := c.CreateAlert(ctx, "machine-a", []*models.Alert{alert})
				require.NoError(t, err)
			},
			wantRows: 0,
			want:     map[string]int{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := getDBClient(t, t.Context())

			tc.setup(t, c)

			rows, err := c.QueryDecisionCountByScenario(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, tc.wantRows)

			got := make(map[string]int, len(rows))
			for _, row := range rows {
				got[row.Machine] += row.Count
			}

			require.Equal(t, tc.want, got)
		})
	}
}
