package database

import (
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
)

// The longest decision must be picked among the decisions matching the query
// filters. Otherwise a longer filtered-out decision (eg. coming from CAPI while
// the bouncer asked for origin=crowdsec) hides the matching one, and the
// bouncer never receives it.
func TestDecisionDedupRespectsFilters(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		filters map[string][]string
		want    []string
	}{
		{"origin filter", "active", map[string][]string{"origins": {"crowdsec"}}, []string{"crowdsec"}},
		{"several origins", "active", map[string][]string{"origins": {"crowdsec,CAPI"}}, []string{"CAPI"}},
		{"unknown origin", "active", map[string][]string{"origins": {"lists"}}, []string{}},
		{"scenario filter", "active", map[string][]string{"scenarios_containing": {"ssh-bf"}}, []string{"CAPI"}},
		{"scenario exclusion", "active", map[string][]string{"scenarios_not_containing": {"http-bf"}}, []string{"CAPI"}},
		{"scenario exclusion matching everything", "active", map[string][]string{"scenarios_not_containing": {"ssh-bf"}}, []string{}},
		{"no filter", "active", nil, []string{"CAPI"}},
		{"delta stream with origin filter", "delta", map[string][]string{"origins": {"crowdsec"}}, []string{"crowdsec"}},
		{"delta stream without filter", "delta", nil, []string{"CAPI"}},
		{"active delta with origin filter", "active_delta", map[string][]string{"origins": {"crowdsec"}}, []string{"crowdsec"}},
		{"active delta with scenario filter", "active_delta", map[string][]string{"scenarios_containing": {"ssh-bf"}}, []string{"CAPI"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c := getDBClient(t, ctx)
			t.Cleanup(func() { require.NoError(t, c.Close()) })
			now := time.Now().UTC().Truncate(time.Second)

			seed := func(origin string, duration time.Duration) {
				_, err := c.Ent.Decision.Create().
					SetUntil(now.Add(duration)).
					SetScenario("crowdsecurity/ssh-bf").
					SetType("ban").
					SetScope("Ip").
					SetValue("192.0.2.42").
					SetOrigin(origin).
					Save(ctx)
				require.NoError(t, err)
			}
			seed("crowdsec", time.Hour)
			seed("CAPI", 4*time.Hour)

			var (
				decisions []*ent.Decision
				err       error
			)

			switch tc.query {
			case "active":
				decisions, err = c.QueryAllDecisionsWithFilters(ctx, now, tc.filters)
			case "delta":
				after := now.Add(5 * time.Hour)
				decisions, err = c.QueryExpiredDecisionsSinceWithFilters(ctx, after, &now, tc.filters)
			case "active_delta":
				// what the stream controller sends on a delta pull: cursor + page size
				filters := map[string][]string{"id_gt": {"0"}, "limit": {"100"}}
				maps.Copy(filters, tc.filters)
				decisions, err = c.QueryAllDecisionsWithFilters(ctx, now, filters)
			default:
				t.Fatalf("unknown query %q", tc.query)
			}
			require.NoError(t, err)

			origins := make([]string, len(decisions))
			for i, d := range decisions {
				origins[i] = d.Origin
			}
			require.Equal(t, tc.want, origins)
		})
	}
}
