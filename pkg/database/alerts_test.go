package database

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/alert"
)

func TestAlertsCountPerScenario(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	for _, a := range []struct {
		scenario string
		kind     string
	}{
		{"ssh-bf", "crowdsec"},
		{"ssh-bf", "crowdsec"},
		{"ssh-bf", "waf"},
		{"vpatch", "waf"},
		{"legacy", ""}, // kind left NULL, as for alerts created before the field existed
	} {
		create := c.Ent.Alert.Create().SetScenario(a.scenario)
		if a.kind != "" {
			create = create.SetKind(a.kind)
		}

		_, err := create.Save(ctx)
		require.NoError(t, err)
	}

	counts, err := c.AlertsCountPerScenario(ctx, map[string][]string{})
	require.NoError(t, err)
	require.ElementsMatch(t, []AlertsByScenario{
		{Scenario: "ssh-bf", Kind: "crowdsec", Count: 2},
		{Scenario: "ssh-bf", Kind: "waf", Count: 1},
		{Scenario: "vpatch", Kind: "waf", Count: 1},
		{Scenario: "legacy", Kind: "", Count: 1},
	}, counts)
}

// createPagingAlerts creates n alerts and returns their ids, oldest first. Even ones
// match the "even" scenario.
func createPagingAlerts(t *testing.T, ctx context.Context, c *Client, n int) []int {
	t.Helper()

	owner, err := c.Ent.Machine.Create().SetMachineId("paging").SetPassword("x").SetIpAddress("127.0.0.1").Save(ctx)
	require.NoError(t, err)

	start := time.Now().UTC().Add(-24 * time.Hour)
	ids := make([]int, n)

	for i := range n {
		scenario := "odd"
		if i%2 == 0 {
			scenario = "even"
		}

		at := start.Add(time.Duration(i) * time.Minute)

		a, err := c.Ent.Alert.Create().SetScenario(scenario).SetCreatedAt(at).SetStartedAt(at).SetOwner(owner).Save(ctx)
		require.NoError(t, err)

		ids[i] = a.ID
	}

	return ids
}

func alertIDs(alerts []*ent.Alert) []int {
	ids := make([]int, len(alerts))
	for i, a := range alerts {
		ids[i] = a.ID
	}

	return ids
}

func TestQueryAlertWithFilter_Paging(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	// "even" alerts fill exactly two pages
	all := createPagingAlerts(t, ctx, c, 4*paginationSize)

	even := make([]int, 0, len(all)/2)
	for i := 0; i < len(all); i += 2 {
		even = append(even, all[i])
	}

	filters := []struct {
		name   string
		filter map[string][]string
		want   []int
	}{
		{"no filter", nil, all},
		{"two full pages", map[string][]string{"scenario": {"even"}}, even},
		{"one match", map[string][]string{"scenario": {"even"}, "until": {"23h59m"}}, even[:1]},
		{"no match", map[string][]string{"scenario": {"none"}}, []int{}},
	}

	limits := []struct {
		param string // empty: not sent
		want  int    // 0: no limit
	}{
		{"", defaultLimit},
		{"0", 0},
		{"1", 1},
		{"50", 50},
		{"99", 99},
		{"100", 100},
		{"101", 101},
		{"200", 200},
		{"250", 250},
		{"1000", 1000},
	}

	for _, f := range filters {
		for _, sort := range []string{"", "DESC", "ASC"} {
			for _, limit := range limits {
				t.Run(fmt.Sprintf("%s/sort=%s/limit=%s", f.name, sort, limit.param), func(t *testing.T) {
					filter := maps.Clone(f.filter)
					if filter == nil {
						filter = map[string][]string{}
					}

					if sort != "" {
						filter["sort"] = []string{sort}
					}

					if limit.param != "" {
						filter["limit"] = []string{limit.param}
					}

					want := slices.Clone(f.want)
					if sort != "ASC" {
						slices.Reverse(want)
					}

					if limit.want != 0 && limit.want < len(want) {
						want = want[:limit.want]
					}

					alerts, err := c.QueryAlertWithFilter(ctx, filter)
					require.NoError(t, err)
					require.Equal(t, want, alertIDs(alerts))
				})
			}
		}
	}

	_, err := c.QueryAlertWithFilter(ctx, map[string][]string{"limit": {"abc"}})
	require.ErrorIs(t, err, QueryFail)
}

func TestQueryAlertWithFilter_Edges(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	ids := createPagingAlerts(t, ctx, c, paginationSize+1)

	for _, id := range ids {
		require.NoError(t, c.Ent.Event.Create().SetTime(time.Now()).SetSerialized("[]").SetOwnerID(id).Exec(ctx))
		require.NoError(t, c.Ent.Meta.Create().SetKey("k").SetValue("v").SetOwnerID(id).Exec(ctx))
		require.NoError(t, c.Ent.Decision.Create().SetUntil(time.Now()).SetScenario("s").SetType("ban").
			SetScope("Ip").SetValue("1.2.3.4").SetOrigin("test").SetOwnerID(id).Exec(ctx))
	}

	for _, tc := range []struct {
		withDecisions []string
		want          int
	}{
		{nil, 1},
		{[]string{"true"}, 1},
		{[]string{"false"}, 0},
	} {
		t.Run(fmt.Sprintf("with_decisions=%v", tc.withDecisions), func(t *testing.T) {
			filter := map[string][]string{"limit": {"0"}}
			if tc.withDecisions != nil {
				filter["with_decisions"] = tc.withDecisions
			}

			alerts, err := c.QueryAlertWithFilter(ctx, filter)
			require.NoError(t, err)
			require.Len(t, alerts, len(ids))

			for _, a := range alerts {
				require.Len(t, a.Edges.Events, 1)
				require.Len(t, a.Edges.Metas, 1)
				require.Len(t, a.Edges.Decisions, tc.want)
				require.Equal(t, "paging", a.Edges.Owner.MachineId)
			}
		})
	}
}

// Alerts are sorted by id, even when the clock went backwards.
func TestQueryAlertWithFilter_SortsByID(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	now := time.Now().UTC()
	ids := make([]int, 3)

	for i := range ids {
		a, err := c.Ent.Alert.Create().SetScenario("s").SetCreatedAt(now.Add(-time.Duration(i) * time.Hour)).Save(ctx)
		require.NoError(t, err)

		ids[i] = a.ID
	}

	alerts, err := c.QueryAlertWithFilter(ctx, map[string][]string{"sort": {"ASC"}})
	require.NoError(t, err)
	require.Equal(t, ids, alertIDs(alerts))

	slices.Reverse(ids)

	alerts, err = c.QueryAlertWithFilter(ctx, nil) // DESC by default
	require.NoError(t, err)
	require.Equal(t, ids, alertIDs(alerts))
}

func TestAlertOrder(t *testing.T) {
	order := func(dialect string, param string) string {
		s := sql.Dialect(dialect).Select().From(sql.Table(alert.Table))
		alertOrder("DESC", map[string][]string{param: {"x"}})(s)

		query, _ := s.Query()

		return query
	}

	for _, param := range []string{"ip", "range", "origin", "decision_type", "has_active_decision"} {
		require.Contains(t, order(dialect.Postgres, param), `ORDER BY "alerts"."id" + 0 DESC`, param)
		require.Contains(t, order(dialect.SQLite, param), "ORDER BY `alerts`.`id` DESC", param)
	}

	require.Contains(t, order(dialect.Postgres, "include_capi"), `ORDER BY "alerts"."id" DESC`)
}

func TestQueryAlertWithFilter_NegativeLimit(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	createPagingAlerts(t, ctx, c, 1)

	alerts, err := c.QueryAlertWithFilter(ctx, map[string][]string{"limit": {"-1"}})
	require.NoError(t, err)
	require.Empty(t, alerts)
}

func TestQueryAlertWithFilter_LoadsOnlyTheLimit(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	createPagingAlerts(t, ctx, c, 2*paginationSize)

	loaded := 0

	c.Ent.Alert.Intercept(ent.InterceptFunc(func(next ent.Querier) ent.Querier {
		return ent.QuerierFunc(func(ctx context.Context, query ent.Query) (ent.Value, error) {
			value, err := next.Query(ctx, query)
			if alerts, ok := value.([]*ent.Alert); ok {
				loaded += len(alerts)
			}

			return value, err
		})
	}))

	for _, limit := range []int{1, 50, paginationSize + 1} {
		loaded = 0

		alerts, err := c.QueryAlertWithFilter(ctx, map[string][]string{"limit": {strconv.Itoa(limit)}})
		require.NoError(t, err)
		require.Len(t, alerts, limit)
		require.Equal(t, limit, loaded)
	}
}

// An alert created while listing must not shift the next pages.
func TestQueryAlertWithFilter_InsertBetweenPages(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	want := createPagingAlerts(t, ctx, c, 2*paginationSize)
	slices.Reverse(want)

	inserted := false

	c.Ent.Alert.Intercept(ent.InterceptFunc(func(next ent.Querier) ent.Querier {
		return ent.QuerierFunc(func(ctx context.Context, query ent.Query) (ent.Value, error) {
			value, err := next.Query(ctx, query)
			if _, ok := value.([]*ent.Alert); ok && !inserted {
				inserted = true

				require.NoError(t, c.Ent.Alert.Create().SetScenario("new").Exec(ctx))
			}

			return value, err
		})
	}))

	alerts, err := c.QueryAlertWithFilter(ctx, map[string][]string{"limit": {"0"}})
	require.NoError(t, err)
	require.True(t, inserted)
	require.Equal(t, want, alertIDs(alerts))
}
