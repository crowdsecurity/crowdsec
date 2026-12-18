package csplugin

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func testAlerts() []*models.Alert {
	return []*models.Alert{
		{
			Source: &models.Source{Scope: new("Ip"), Value: new("1.2.3.4")},
			Meta: models.Meta{
				{Key: "service", Value: "ssh"},
			},
			Events: []*models.Event{
				{Meta: models.Meta{
					{Key: "source_ip", Value: "1.2.3.4"},
					{Key: "service", Value: "ssh"},
				}},
				{Meta: models.Meta{
					{Key: "source_ip", Value: "1.2.3.4"},
				}},
			},
			Decisions: []*models.Decision{
				{Type: new("ban"), Value: new("1.2.3.4")},
			},
		},
		{
			Source: &models.Source{Scope: new("Range"), Value: new("5.6.7.0/24")},
			Meta: models.Meta{
				{Key: "service", Value: "http"},
			},
			Events: []*models.Event{
				{Meta: models.Meta{
					{Key: "source_ip", Value: "5.6.7.8"},
				}},
			},
			Decisions: []*models.Decision{
				{Type: new("captcha"), Value: new("5.6.7.8")},
				{Type: new("ban"), Value: new("5.6.7.8")},
			},
		},
		{
			// same source as the first alert: GetSources must not repeat it
			Source: &models.Source{Scope: new("Ip"), Value: new("1.2.3.4")},
		},
	}
}

func TestFormatAlertsHelpers(t *testing.T) {
	tests := []struct {
		name     string
		format   string
		alerts   []*models.Alert
		expected string
	}{
		{
			name:     "event meta values of one alert",
			format:   `{{ range . }}{{ GetMeta . "source_ip" | join "," }};{{ end }}`,
			alerts:   testAlerts(),
			expected: "1.2.3.4,1.2.3.4;5.6.7.8;;",
		},
		{
			name:     "alert meta",
			format:   `{{ range . }}{{ GetAlertMeta . "service" }};{{ end }}`,
			alerts:   testAlerts(),
			expected: "ssh;http;;",
		},
		{
			name:     "event meta of a single event",
			format:   `{{ range . }}{{ range .Events }}{{ GetEventMeta . "source_ip" }},{{ end }}{{ end }}`,
			alerts:   testAlerts(),
			expected: "1.2.3.4,1.2.3.4,5.6.7.8,",
		},
		{
			name:     "sources are distinct",
			format:   `{{ GetSources . | join "," }}`,
			alerts:   testAlerts(),
			expected: "1.2.3.4,5.6.7.0/24",
		},
		{
			name:     "decisions of all alerts",
			format:   `{{ range GetDecisions . }}{{ .Type }}/{{ .Value }} {{ end }}`,
			alerts:   testAlerts(),
			expected: "ban/1.2.3.4 captcha/5.6.7.8 ban/5.6.7.8 ",
		},
		{
			name:     "events of all alerts",
			format:   `{{ len (GetEvents .) }}`,
			alerts:   testAlerts(),
			expected: "3",
		},
		{
			name:   "nil alert and empty source are skipped",
			format: `{{ len (GetSources .) }}/{{ len (GetDecisions .) }}/{{ len (GetEvents .) }}`,
			alerts: []*models.Alert{
				nil,
				{Source: nil},
				{Source: &models.Source{Scope: new("Ip")}},
			},
			expected: "0/0/0",
		},
		{
			name:   "nil alert, event and meta are skipped",
			format: `{{ GetAlertMeta (index . 0) "service" }}|{{ GetAlertMeta (index . 1) "service" }}|{{ GetEventMeta (index (GetEvents .) 0) "service" }}|{{ GetEventMeta (index (GetEvents .) 1) "service" }}|{{ GetMeta (index . 1) "service" | join "," }}`,
			alerts: []*models.Alert{
				nil,
				{
					Meta: models.Meta{
						nil,
						{Key: "service", Value: "ssh"},
					},
					Events: []*models.Event{
						nil,
						{Meta: models.Meta{
							nil,
							{Key: "service", Value: "ssh"},
						}},
					},
				},
			},
			expected: "|ssh||ssh|ssh",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := FormatAlerts(tt.format, tt.alerts)
			require.NoError(t, err)
			require.Equal(t, tt.expected, out)
		})
	}
}

func TestFormatAlertsInvalidTemplate(t *testing.T) {
	_, err := FormatAlerts(`{{ GetMeta }}`, testAlerts())
	require.ErrorContains(t, err, "wrong number of args")
}
