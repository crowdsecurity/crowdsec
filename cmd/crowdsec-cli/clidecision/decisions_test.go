package clidecision

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func TestDecisionsToTableSkipsExpired(t *testing.T) {
	newAlert := func(valueDurations ...string) *models.Alert {
		alert := &models.Alert{}
		for i := 0; i < len(valueDurations); i += 2 {
			alert.Decisions = append(alert.Decisions, &models.Decision{
				Simulated: new(bool),
				Type:      new("ban"),
				Scope:     new("Ip"),
				Value:     &valueDurations[i],
				Duration:  &valueDurations[i+1],
			})
		}

		return alert
	}

	tests := []struct {
		name     string
		alerts   models.GetAlertsResponse
		expected [][]string
	}{
		{
			name:     "expired and just deleted",
			alerts:   models.GetAlertsResponse{newAlert("1.2.3.4", "-2s", "5.6.7.8", "0s", "9.9.9.9", "4h0m0s")},
			expected: [][]string{{"9.9.9.9", "4h0m0s"}},
		},
		{
			name:     "expired does not hide an active duplicate in the same alert",
			alerts:   models.GetAlertsResponse{newAlert("1.2.3.4", "-2s", "1.2.3.4", "1s")},
			expected: [][]string{{"1.2.3.4", "1s"}},
		},
		{
			name: "expired does not hide an active duplicate in another alert",
			alerts: models.GetAlertsResponse{
				newAlert("1.2.3.4", "-1h0m0s", "9.9.9.9", "4h0m0s"),
				newAlert("1.2.3.4", "3h0m0s"),
			},
			expected: [][]string{{"9.9.9.9", "4h0m0s"}, {"1.2.3.4", "3h0m0s"}},
		},
		{
			name:     "no active decision left",
			alerts:   models.GetAlertsResponse{newAlert("1.2.3.4", "-2s")},
			expected: [][]string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// no output format: only check what is left to print
			cli := New(func() *csconfig.Config {
				return &csconfig.Config{Cscli: &csconfig.CscliCfg{}}
			})

			require.NoError(t, cli.decisionsToTable(&tc.alerts, false))

			got := make([][]string, 0, len(tc.alerts))

			for _, alert := range tc.alerts {
				row := []string{}
				for _, d := range alert.Decisions {
					row = append(row, *d.Value, *d.Duration)
				}

				got = append(got, row)
			}

			require.Equal(t, tc.expected, got)
		})
	}
}
