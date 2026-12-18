package csplugin

import (
	"html"
	"os"
	"text/template"

	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/cticlient/ctiexpr"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

// funcMap holds the helpers available in notification templates, on top of the
// sprig functions. The template data is a []*models.Alert.
var funcMap = template.FuncMap{
	// GetMeta returns every value of an event meta key for one alert.
	"GetMeta": func(a *models.Alert, metaName string) []string {
		if a == nil {
			return nil
		}
		var metaValues []string
		for _, evt := range a.Events {
			if evt == nil {
				continue
			}
			for _, meta := range evt.Meta {
				if meta != nil && meta.Key == metaName {
					metaValues = append(metaValues, meta.Value)
				}
			}
		}
		return metaValues
	},
	// GetAlertMeta returns the alert meta value for a key, or "".
	"GetAlertMeta": func(a *models.Alert, metaName string) string {
		if a == nil {
			return ""
		}
		for _, meta := range a.Meta {
			if meta != nil && meta.Key == metaName {
				return meta.Value
			}
		}
		return ""
	},
	// GetEventMeta returns the meta value for a key in one event, or "".
	"GetEventMeta": func(e *models.Event, metaName string) string {
		if e == nil {
			return ""
		}
		for _, meta := range e.Meta {
			if meta != nil && meta.Key == metaName {
				return meta.Value
			}
		}
		return ""
	},
	// GetSources returns the distinct, non-empty source values of the alerts, in order of appearance.
	"GetSources": func(alerts []*models.Alert) []string {
		seen := make(map[string]struct{})
		var values []string
		for _, a := range alerts {
			if a == nil || a.Source == nil {
				continue
			}
			value := a.Source.GetValue()
			if value == "" {
				continue
			}
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			values = append(values, value)
		}
		return values
	},
	// GetDecisions returns the decisions of all the alerts.
	"GetDecisions": func(alerts []*models.Alert) []*models.Decision {
		var decisions []*models.Decision
		for _, a := range alerts {
			if a == nil {
				continue
			}
			decisions = append(decisions, a.Decisions...)
		}
		return decisions
	},
	// GetEvents returns the events of all the alerts.
	"GetEvents": func(alerts []*models.Alert) []*models.Event {
		var events []*models.Event
		for _, a := range alerts {
			if a == nil {
				continue
			}
			events = append(events, a.Events...)
		}
		return events
	},
	"CrowdsecCTI": func(x string) any {
		ret, err := ctiexpr.CrowdsecCTI(x)
		if err != nil {
			log.Warningf("error while calling CrowdsecCTI : %s", err)
		}
		return ret
	},
	"Hostname":   os.Hostname,
	"HTMLEscape": html.EscapeString,
}
