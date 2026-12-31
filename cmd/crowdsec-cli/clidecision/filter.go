package clidecision

import (
	"slices"
	"strings"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/csnet"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

// filterDecisions keeps the active decisions that match all the given IPs or ranges, and the alerts that still have some.
//
// LAPI selects alerts, and returns each one with all its decisions, even expired: an import or a blocklist can have thousands.
func filterDecisions(alerts models.GetAlertsResponse, contained bool, values ...string) (models.GetAlertsResponse, error) {
	queries := make([]csnet.Range, 0, len(values))

	for _, value := range values {
		if value == "" {
			continue
		}

		rng, err := csnet.NewRange(value)
		if err != nil {
			return nil, err
		}

		queries = append(queries, rng)
	}

	if len(queries) == 0 {
		return alerts, nil
	}

	for _, alert := range alerts {
		alert.Decisions = slices.DeleteFunc(alert.Decisions, func(d *models.Decision) bool {
			return isExpired(d) || !decisionMatches(d, contained, queries)
		})
	}

	return slices.DeleteFunc(alerts, func(a *models.Alert) bool {
		return len(a.Decisions) == 0
	}), nil
}

// isExpired returns true if the decision has no time left, or was deleted: LAPI keeps it as long as its alert.
func isExpired(decision *models.Decision) bool {
	left, err := time.ParseDuration(*decision.Duration)

	return err == nil && left <= 0
}

func decisionMatches(decision *models.Decision, contained bool, queries []csnet.Range) bool {
	// other scopes can have a value that looks like an IP
	if !strings.EqualFold(*decision.Scope, types.Ip) && !strings.EqualFold(*decision.Scope, types.Range) {
		return false
	}

	rng, err := csnet.NewRange(*decision.Value)
	if err != nil {
		return false
	}

	for _, query := range queries {
		outer, inner := rng, query
		if contained {
			outer, inner = query, rng
		}

		if !outer.Contains(inner) {
			return false
		}
	}

	return true
}
