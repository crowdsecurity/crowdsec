package apiserver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/modelscapi"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

func TestShouldForcePullBlocklist(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	const blocklistName = "blocklist1"

	tests := []struct {
		name  string
		setup func(t *testing.T, api *apic)
		want  bool
	}{
		{
			name: "no decisions for the blocklist", setup: func(*testing.T, *apic) {}, want: true,
		},
		{
			name: "all decisions have enough lifetime",
			setup: func(t *testing.T, api *apic) {
				addBlocklistDecision(t, api, "lists:"+blocklistName, "10.0.0.1", now.Add(24*time.Hour))
				addBlocklistDecision(t, api, "lists:"+blocklistName, "10.0.0.2", now.Add(24*time.Hour))
			},
			want: false,
		},
		{
			name: "older alert has a decision about to expire",
			setup: func(t *testing.T, api *apic) {
				addBlocklistDecision(t, api, "lists:"+blocklistName, "10.0.0.1", now.Add(time.Hour))
				addBlocklistDecision(t, api, "lists:"+blocklistName, "10.0.0.2", now.Add(24*time.Hour))
			},
			want: true,
		},
		{
			name: "latest alert is empty but older decisions are fresh",
			setup: func(t *testing.T, api *apic) {
				addBlocklistDecision(t, api, "lists:"+blocklistName, "10.0.0.1", now.Add(24*time.Hour))
				api.dbClient.Ent.Alert.Create().SetScenario("blocklist1").SetSourceScope("lists:" + blocklistName).SaveX(ctx)
			},
			want: false,
		},
		{
			name: "decisions of another blocklist are ignored",
			setup: func(t *testing.T, api *apic) {
				addBlocklistDecision(t, api, "lists:"+blocklistName, "10.0.0.1", now.Add(24*time.Hour))
				addBlocklistDecision(t, api, "lists:other", "10.0.0.2", now.Add(time.Hour))
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := getAPIC(t, ctx)
			api.pullInterval = 2 * time.Hour
			tc.setup(t, api)

			got, err := api.ShouldForcePullBlocklist(ctx, &modelscapi.BlocklistLink{Name: new(blocklistName)})
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func addBlocklistDecision(t *testing.T, api *apic, sourceScope, value string, until time.Time) {
	t.Helper()

	ctx := t.Context()

	alertInstance := api.dbClient.Ent.Alert.Create().
		SetScenario("blocklist1").
		SetSourceScope(sourceScope).
		SaveX(ctx)

	api.dbClient.Ent.Decision.Create().
		SetOrigin(types.ListOrigin).
		SetType("ban").
		SetValue(value).
		SetScope("Ip").
		SetScenario("blocklist1").
		SetUntil(until).
		SetOwnerID(alertInstance.ID).
		ExecX(ctx)
}
