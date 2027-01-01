//go:build !no_db_sqlite && !sqlite_modernc

package database

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
)

func BenchmarkQueryAlertWithFilterSQLite(b *testing.B) {
	for _, wal := range []bool{false, true} {
		b.Run(fmt.Sprintf("wal=%t", wal), func(b *testing.B) {
			ctx := b.Context()
			c, err := NewClient(ctx, &csconfig.DatabaseCfg{
				Type:   "sqlite",
				DbPath: filepath.Join(b.TempDir(), "alerts.db"),
				UseWal: &wal,
			}, nil)
			require.NoError(b, err)
			b.Cleanup(func() { require.NoError(b, c.Close()) })

			want := seedAlertDecisionBenchmark(b, c)
			filter := map[string][]string{
				"decision_type":       {"ban"},
				"origin":              {"crowdsec"},
				"has_active_decision": {"1"},
			}

			var got []*ent.Alert

			for b.Loop() {
				got, err = c.QueryAlertWithFilter(ctx, filter)
				if err != nil {
					b.Fatal(err)
				}
			}

			require.Equal(b, want, alertIDs(got))
		})
	}
}

// A few CAPI alerts own most decisions, as in #4464. Spreading them evenly
// would hide the cost of looking through a large blocklist for a local ban.
func seedAlertDecisionBenchmark(b *testing.B, c *Client) []int {
	b.Helper()

	ctx := b.Context()
	now := time.Now().UTC()
	active, expired := now.Add(24*time.Hour), now.Add(-24*time.Hour)
	value := 0

	addAlert := func(origin string, count int, until time.Time) int {
		b.Helper()

		a, err := c.Ent.Alert.Create().SetScenario("benchmark").Save(ctx)
		require.NoError(b, err)

		for count > 0 {
			batch := make([]*ent.DecisionCreate, min(count, 1000))
			for i := range batch {
				value++
				batch[i] = c.Ent.Decision.Create().SetOwnerID(a.ID).
					SetScenario(a.Scenario).SetOrigin(origin).SetType("ban").SetUntil(until).
					SetScope("Ip").SetValue(fmt.Sprintf("10.0.%d.%d", value/256, value%256))
			}

			require.NoError(b, c.Ent.Decision.CreateBulk(batch...).Exec(ctx))
			count -= len(batch)
		}

		return a.ID
	}

	addAlert("CAPI", 16363, active)
	addAlert("CAPI", 13635, expired)
	for range 82 {
		addAlert("CAPI", 1, expired)
	}

	var want []int
	for range 17 {
		want = append(want, addAlert("crowdsec", 1, active))
	}
	for range 4 {
		addAlert("cscli", 1, active)
	}
	for range 2 {
		addAlert("", 0, expired)
	}

	slices.Reverse(want)

	return want
}
