package database

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/csnet"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

func TestAlertIPFilterMatchesOneDecision(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	// one alert with many decisions, as created by a blocklist pull
	for _, values := range [][]string{{"1.2.3.4", "9.9.9.9"}, {"2001:db8::1", "2001:db8::9"}} {
		owner, err := c.Ent.Alert.Create().SetScenario("test").Save(ctx)
		require.NoError(t, err)

		for _, value := range values {
			rng, err := csnet.NewRange(value)
			require.NoError(t, err)

			_, err = c.Ent.Decision.Create().
				SetUntil(time.Now().UTC().Add(time.Hour)).
				SetScenario("test").
				SetType("ban").
				SetScope("Ip").
				SetValue(value).
				SetOrigin("lists").
				SetStartIP(rng.Start.Addr).
				SetStartSuffix(rng.Start.Sfx).
				SetEndIP(rng.End.Addr).
				SetEndSuffix(rng.End.Sfx).
				SetIPSize(int64(rng.Size())).
				SetOwner(owner).
				Save(ctx)
			require.NoError(t, err)
		}
	}

	tests := []struct {
		name   string
		filter map[string][]string
		want   int
	}{
		{"ipv4 decision", map[string][]string{"ip": {"1.2.3.4"}}, 1},
		{"ipv4 between decisions", map[string][]string{"ip": {"5.5.5.5"}}, 0},
		{"ipv4 range between decisions", map[string][]string{"range": {"5.5.5.0/24"}, "contains": {"false"}}, 0},
		{"ipv6 decision", map[string][]string{"ip": {"2001:db8::1"}}, 1},
		{"ipv6 between decisions", map[string][]string{"ip": {"2001:db8::5"}}, 0},
		{"ipv6 range between decisions", map[string][]string{"range": {"2001:db8::4/127"}, "contains": {"false"}}, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			alerts, err := c.QueryAlertWithFilter(ctx, tc.filter)
			require.NoError(t, err)
			require.Len(t, alerts, tc.want)
		})
	}
}

// createIPAlerts creates one alert per scenario, with decisions on the given addresses,
// and returns the names in creation order.
func createIPAlerts(t *testing.T, ctx context.Context, c *Client) []string {
	t.Helper()

	alerts := []struct {
		name   string
		values []string
		until  time.Duration
	}{
		{"v4 ip", []string{"10.1.2.3"}, time.Hour},
		{"v4 expired", []string{"10.1.2.3"}, -time.Hour},
		{"v4 /24", []string{"10.1.2.0/24"}, time.Hour},
		{"v4 /8", []string{"10.0.0.0/8"}, time.Hour},
		{"v4 /0", []string{"0.0.0.0/0"}, time.Hour},
		{"v4 several", []string{"10.1.2.3", "10.1.2.0/25", "10.1.2.4", "10.1.2.3"}, time.Hour},
		{"v4 other", []string{"192.0.2.1", "9.255.255.255", "11.0.0.0"}, time.Hour},
		{"v6 ip", []string{"2001:db8::1"}, time.Hour},
		{"v6 /126", []string{"2001:db8::/126"}, time.Hour},
		{"v6 /64", []string{"2001:db8::/64"}, time.Hour},
		{"v6 /32", []string{"2001:db8::/32"}, time.Hour},
		{"v6 /16", []string{"2001::/16"}, time.Hour},
		{"v6 several", []string{"2001:db8::1", "2001:db8::/48", "2001:db8::1"}, time.Hour},
		// the last one has the same start_ip and end_ip as 10.1.2.3
		{"v6 other", []string{"2001:db8::5", "2001:db8:0:1::1", "2001:db9::1", "0:0:a01:203::/64"}, time.Hour},
		{"no decision", nil, 0},
	}

	newDecision := func(value string, until time.Duration) *ent.DecisionCreate {
		rng, err := csnet.NewRange(value)
		require.NoError(t, err)

		return c.Ent.Decision.Create().
			SetUntil(time.Now().UTC().Add(until)).
			SetScenario("test").
			SetType("ban").
			SetScope("Ip").
			SetValue(value).
			SetOrigin("test").
			SetStartIP(rng.Start.Addr).
			SetStartSuffix(rng.Start.Sfx).
			SetEndIP(rng.End.Addr).
			SetEndSuffix(rng.End.Sfx).
			SetIPSize(int64(rng.Size()))
	}

	names := make([]string, 0, len(alerts))

	for _, a := range alerts {
		owner, err := c.Ent.Alert.Create().SetScenario(a.name).Save(ctx)
		require.NoError(t, err)

		for _, value := range a.values {
			require.NoError(t, newDecision(value, a.until).SetOwner(owner).Exec(ctx))
		}

		names = append(names, a.name)
	}

	// decisions without an alert must not match anything
	for _, value := range []string{"10.1.2.3", "2001:db8::1"} {
		require.NoError(t, newDecision(value, time.Hour).Exec(ctx))
	}

	return names
}

// The list, the count and the deletion share the filter, so check the three of them.
func TestAlertIPFilter(t *testing.T) {
	allV4 := []string{"v4 ip", "v4 expired", "v4 /24", "v4 /8", "v4 /0", "v4 several", "v4 other"}
	allV6 := []string{"v6 ip", "v6 /126", "v6 /64", "v6 /32", "v6 /16", "v6 several", "v6 other"}

	tests := []struct {
		name   string
		filter map[string][]string
		want   []string
	}{
		{"v4 ip", map[string][]string{"ip": {"10.1.2.3"}}, []string{"v4 ip", "v4 expired", "v4 /24", "v4 /8", "v4 /0", "v4 several"}},
		{"v4 first of range", map[string][]string{"ip": {"10.1.2.0"}}, []string{"v4 /24", "v4 /8", "v4 /0", "v4 several"}},
		{"v4 last of range", map[string][]string{"ip": {"10.1.2.255"}}, []string{"v4 /24", "v4 /8", "v4 /0"}},
		{"v4 only the widest", map[string][]string{"ip": {"203.0.113.1"}}, []string{"v4 /0"}},
		{"v4 range", map[string][]string{"range": {"10.1.2.0/25"}}, []string{"v4 /24", "v4 /8", "v4 /0", "v4 several"}},
		{"v4 range, not a smaller one with the same start", map[string][]string{"range": {"10.1.2.0/24"}}, []string{"v4 /24", "v4 /8", "v4 /0"}},
		{"v6 range, not a smaller one with the same start", map[string][]string{"range": {"2001:db8::/32"}}, []string{"v6 /32", "v6 /16"}},
		{"v6 range, not its last IP", map[string][]string{"range": {"2001:db8::4/127"}}, []string{"v6 /64", "v6 /32", "v6 /16", "v6 several"}},
		{"v4 /0 contains", map[string][]string{"range": {"0.0.0.0/0"}}, []string{"v4 /0"}},
		{"v4 inside ip", map[string][]string{"ip": {"10.1.2.3"}, "contains": {"false"}}, []string{"v4 ip", "v4 expired", "v4 several"}},
		{"v4 inside /25, same start as a /24", map[string][]string{"range": {"10.1.2.0/25"}, "contains": {"false"}}, []string{"v4 ip", "v4 expired", "v4 several"}},
		{"v4 inside /24", map[string][]string{"range": {"10.1.2.0/24"}, "contains": {"false"}}, []string{"v4 ip", "v4 expired", "v4 /24", "v4 several"}},
		{"v4 inside /8", map[string][]string{"range": {"10.0.0.0/8"}, "contains": {"false"}}, []string{"v4 ip", "v4 expired", "v4 /24", "v4 /8", "v4 several"}},
		{"v4 inside /0", map[string][]string{"range": {"0.0.0.0/0"}, "contains": {"false"}}, allV4},
		{"v4 inside, no match", map[string][]string{"range": {"203.0.113.0/24"}, "contains": {"false"}}, nil},

		{"v6 ip", map[string][]string{"ip": {"2001:db8::1"}}, []string{"v6 ip", "v6 /126", "v6 /64", "v6 /32", "v6 /16", "v6 several"}},
		{"v6 other suffix", map[string][]string{"ip": {"2001:db8::4"}}, []string{"v6 /64", "v6 /32", "v6 /16", "v6 several"}},
		{"v6 other /64", map[string][]string{"ip": {"2001:db8:0:ffff::1"}}, []string{"v6 /32", "v6 /16", "v6 several"}},
		{"v6 only the widest", map[string][]string{"ip": {"2001:dba::1"}}, []string{"v6 /16"}},
		{"v6 same start_ip as an IPv4", map[string][]string{"ip": {"0:0:a01:203::1"}}, []string{"v6 other"}},
		{"v6 no match", map[string][]string{"ip": {"2002::1"}}, nil},
		{"v6 range", map[string][]string{"range": {"2001:db8::/64"}}, []string{"v6 /64", "v6 /32", "v6 /16", "v6 several"}},
		{"v6 inside ip", map[string][]string{"ip": {"2001:db8::1"}, "contains": {"false"}}, []string{"v6 ip", "v6 several"}},
		{"v6 inside /126", map[string][]string{"range": {"2001:db8::/126"}, "contains": {"false"}}, []string{"v6 ip", "v6 /126", "v6 several"}},
		{"v6 inside /64", map[string][]string{"range": {"2001:db8::/64"}, "contains": {"false"}}, []string{"v6 ip", "v6 /126", "v6 /64", "v6 several", "v6 other"}},
		{"v6 inside /0", map[string][]string{"range": {"::/0"}, "contains": {"false"}}, allV6},

		{"with scenario", map[string][]string{"ip": {"10.1.2.3"}, "scenario": {"v4 /24"}}, []string{"v4 /24"}},
		{"with another scenario", map[string][]string{"ip": {"10.1.2.3"}, "scenario": {"v4 other"}}, nil},
		{"with active decision", map[string][]string{"ip": {"10.1.2.3"}, "contains": {"false"}, "has_active_decision": {"true"}}, []string{"v4 ip", "v4 several"}},
		{"with origin", map[string][]string{"ip": {"10.1.2.3"}, "origin": {"lists"}}, nil},
		{"with since", map[string][]string{"ip": {"10.1.2.3"}, "contains": {"false"}, "since": {"1h"}}, []string{"v4 ip", "v4 expired", "v4 several"}},
		{"with until", map[string][]string{"ip": {"10.1.2.3"}, "until": {"1h"}}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c := getDBClient(t, ctx)
			all := createIPAlerts(t, ctx, c)

			list := func(filter map[string][]string, extra ...string) []string {
				merged := maps.Clone(filter)
				if merged == nil {
					merged = map[string][]string{}
				}

				for i := 0; i < len(extra); i += 2 {
					merged[extra[i]] = []string{extra[i+1]}
				}

				alerts, err := c.QueryAlertWithFilter(ctx, merged)
				require.NoError(t, err)

				var names []string
				for _, a := range alerts {
					names = append(names, a.Scenario)
				}

				return names
			}

			require.Equal(t, tc.want, list(tc.filter, "sort", "ASC"))

			newestFirst := slices.Clone(tc.want)
			slices.Reverse(newestFirst)
			require.Equal(t, newestFirst, list(tc.filter))
			require.Equal(t, newestFirst[:min(2, len(newestFirst))], list(tc.filter, "limit", "2"))

			counts, err := c.AlertsCountPerScenario(ctx, tc.filter)
			require.NoError(t, err)
			require.Len(t, counts, len(tc.want))

			for _, count := range counts {
				require.Contains(t, tc.want, count.Scenario)
				require.Equal(t, 1, count.Count)
			}

			deleted, err := c.DeleteAlertWithFilter(ctx, tc.filter)
			require.NoError(t, err)
			require.Equal(t, len(tc.want), deleted)

			kept := slices.DeleteFunc(all, func(name string) bool { return slices.Contains(tc.want, name) })
			require.Equal(t, kept, list(nil, "sort", "ASC"))
		})
	}
}

// An alert has no decision if no profile matched, or if they were deleted.
func TestAlertIPFilterMatchesSource(t *testing.T) {
	sources := []struct {
		name  string
		scope string
		value string
	}{
		{"v4", types.Ip, "10.1.2.3"},
		{"v4 other", types.Ip, "10.1.2.30"},
		{"v4 range", types.Range, "10.1.2.0/24"},
		{"v4 wide range", types.Range, "10.0.0.0/8"},
		{"v6", types.Ip, "2001:db8::1"},
		{"v6 range", types.Range, "2001:db8::/64"},
		{"other scope", "username", "10.1.2.3"},
	}

	tests := []struct {
		name   string
		filter map[string][]string
		want   []string
	}{
		{"v4", map[string][]string{"ip": {"10.1.2.3"}}, []string{"v4 wide range", "v4 range", "v4"}},
		{"v4 as a range", map[string][]string{"range": {"10.1.2.3/32"}}, []string{"v4 wide range", "v4 range", "v4"}},
		{"v4 exact", map[string][]string{"ip": {"10.1.2.3"}, "contains": {"false"}}, []string{"v4"}},
		{"v4 in the ranges only", map[string][]string{"ip": {"10.1.2.4"}}, []string{"v4 wide range", "v4 range"}},
		{"v4 no match", map[string][]string{"ip": {"11.1.2.3"}}, nil},
		{"v4 range", map[string][]string{"range": {"10.1.2.0/24"}}, []string{"v4 wide range", "v4 range"}},
		{"v4 range with host bits", map[string][]string{"range": {"10.1.2.3/24"}}, []string{"v4 wide range", "v4 range"}},
		{"v4 range, not a smaller one", map[string][]string{"range": {"10.1.0.0/16"}}, []string{"v4 wide range"}},
		{"v4 range exact", map[string][]string{"range": {"10.1.2.0/24"}, "contains": {"false"}}, []string{"v4 range"}},
		{"v6", map[string][]string{"ip": {"2001:db8::1"}}, []string{"v6 range", "v6"}},
		{"v6 long form", map[string][]string{"ip": {"2001:0DB8:0::0001"}}, []string{"v6 range", "v6"}},
		{"v6 range", map[string][]string{"range": {"2001:db8::/64"}}, []string{"v6 range"}},
		{"v6 no match", map[string][]string{"ip": {"2001:db9::1"}}, nil},
		{"without active decision", map[string][]string{"ip": {"10.1.2.3"}, "contains": {"false"}, "has_active_decision": {"false"}}, []string{"v4"}},
		{"other filters still apply", map[string][]string{"ip": {"10.1.2.3"}, "scenario": {"v4 other"}}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c := getDBClient(t, ctx)

			for _, s := range sources {
				require.NoError(t, c.Ent.Alert.Create().
					SetScenario(s.name).SetSourceScope(s.scope).SetSourceValue(s.value).Exec(ctx))
			}

			alerts, err := c.QueryAlertWithFilter(ctx, tc.filter)
			require.NoError(t, err)

			var got []string
			for _, a := range alerts {
				got = append(got, a.Scenario)
			}

			require.Equal(t, tc.want, got)

			deleted, err := c.DeleteAlertWithFilter(ctx, tc.filter)
			require.NoError(t, err)
			require.Equal(t, len(tc.want), deleted)

			left, err := c.Ent.Alert.Query().Count(ctx)
			require.NoError(t, err)
			require.Equal(t, len(sources)-len(tc.want), left)
		})
	}
}

// Deleting an alert deletes its decisions, so the source must not match an alert that bans something else.
func TestAlertIPFilterKeepsOtherDecisions(t *testing.T) {
	ctx := t.Context()
	c := getDBClient(t, ctx)

	owner, err := c.Ent.Alert.Create().
		SetScenario("test").SetSourceScope(types.Ip).SetSourceValue("10.1.2.3").Save(ctx)
	require.NoError(t, err)

	require.NoError(t, c.Ent.Decision.Create().
		SetUntil(time.Now().UTC().Add(time.Hour)).
		SetScenario("test").
		SetType("ban").
		SetScope(types.Country).
		SetValue("FR").
		SetOrigin("test").
		SetOwner(owner).
		Exec(ctx))

	for _, contains := range []string{"true", "false"} {
		deleted, err := c.DeleteAlertWithFilter(ctx, map[string][]string{"ip": {"10.1.2.3"}, "contains": {contains}})
		require.NoError(t, err)
		require.Zero(t, deleted)
	}

	count, err := c.Ent.Decision.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, count)
}
