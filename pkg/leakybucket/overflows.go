package leakybucket

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"

	"github.com/davecgh/go-spew/spew"
	"github.com/go-openapi/strfmt"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/alertcontext"
	"github.com/crowdsecurity/crowdsec/pkg/exprhelpers"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

// SourceFromEvent extracts and formats a valid models.Source object from an Event
func SourceFromEvent(evt pipeline.Event, leaky *Leaky) (map[string]models.Source, error) {
	/*if it's already an overflow, we have properly formatted sources.
	we can just twitch them to reflect the requested scope*/
	if evt.Type == pipeline.OVFLW {
		return overflowEventSources(evt, leaky)
	}

	return eventSources(evt, leaky)
}

func overflowEventSources(evt pipeline.Event, leaky *Leaky) (map[string]models.Source, error) {
	srcs := make(map[string]models.Source)

	for k, v := range evt.Overflow.Sources {
		/*the scopes are already similar, nothing to do*/
		if leaky.Factory.Spec.ScopeType.Scope == *v.Scope {
			// but the strings must not be shared: v belongs to the overflow being
			// reprocessed, which is concurrently queued for LAPI
			src := v
			src.Scope = new(string)
			*src.Scope = *v.Scope
			src.Value = new(string)
			*src.Value = *v.Value
			srcs[k] = src

			continue
		}

		/*The bucket requires a decision on scope Range */
		if leaky.Factory.Spec.ScopeType.Scope != types.Range {
			log.Warningf("bucket %s requires scope Range, but can't extrapolate from %s (%s)",
				leaky.Factory.Spec.Name, *v.Scope, *v.Value)
			continue
		}

		/*the original bucket was target IPs, check that we do have range*/
		if *v.Scope == types.Ip {
			src := models.Source{}
			src.AsName = v.AsName
			src.AsNumber = v.AsNumber
			src.Cn = v.Cn
			src.Latitude = v.Latitude
			src.Longitude = v.Longitude
			src.Range = v.Range
			src.Value = new(string)
			src.Scope = new(string)
			*src.Scope = leaky.Factory.Spec.ScopeType.Scope
			*src.Value = ""

			if v.Range != "" {
				*src.Value = v.Range
			}

			if leaky.Factory.Spec.ScopeType.RunTimeFilter != nil {
				retValue, err := exprhelpers.Run(leaky.Factory.Spec.ScopeType.RunTimeFilter, map[string]any{"evt": &evt}, leaky.logger, leaky.Factory.Spec.Debug)
				if err != nil {
					return srcs, fmt.Errorf("while running scope filter: %w", err)
				}

				value, ok := retValue.(string)
				if !ok {
					value = ""
				}

				src.Value = &value
			}

			if *src.Value == "" {
				log.Warningf("bucket %s requires scope Range, but none was provided. It seems that the %s wasn't enriched to include its range.", leaky.Factory.Spec.Name, *v.Value)
				continue
			}

			srcs[*src.Value] = src
		}
	}

	return srcs, nil
}

func eventSources(evt pipeline.Event, leaky *Leaky) (map[string]models.Source, error) {
	srcs := make(map[string]models.Source)

	src := models.Source{}

	switch leaky.Factory.Spec.ScopeType.Scope {
	case types.Range, types.Ip:
		v, ok := evt.Meta["source_ip"]
		if !ok {
			return srcs, fmt.Errorf("scope is %s but Meta[source_ip] doesn't exist", leaky.Factory.Spec.ScopeType.Scope)
		}

		if net.ParseIP(v) == nil {
			return srcs, fmt.Errorf("scope is %s but '%s' isn't a valid ip", leaky.Factory.Spec.ScopeType.Scope, v)
		}

		src.IP = v
		// not &leaky.Factory.Spec.ScopeType.Scope: the factory is shared by every
		// bucket of the scenario, and postoverflow statics write through this pointer
		src.Scope = new(string)
		*src.Scope = leaky.Factory.Spec.ScopeType.Scope

		if v, ok := evt.Enriched["ASNumber"]; ok {
			src.AsNumber = v
		} else if v, ok := evt.Enriched["ASNNumber"]; ok {
			src.AsNumber = v
		}

		if v, ok := evt.Enriched["IsoCode"]; ok {
			src.Cn = v
		}

		if v, ok := evt.Enriched["ASNOrg"]; ok {
			src.AsName = v
		}

		if v, ok := evt.Enriched["Latitude"]; ok {
			l, err := strconv.ParseFloat(v, 32)
			if err != nil {
				log.Warningf("bad latitude %s : %s", v, err)
			}

			src.Latitude = float32(l)
		}

		if v, ok := evt.Enriched["Longitude"]; ok {
			l, err := strconv.ParseFloat(v, 32)
			if err != nil {
				log.Warningf("bad longitude %s : %s", v, err)
			}

			src.Longitude = float32(l)
		}

		if v, ok := evt.Meta["SourceRange"]; ok && v != "" {
			_, ipNet, err := net.ParseCIDR(v)
			if err != nil {
				return srcs, fmt.Errorf("declared range %s of %s can't be parsed", v, src.IP)
			}

			if ipNet != nil {
				src.Range = ipNet.String()
				leaky.logger.Tracef("Valid range from %s : %s", src.IP, src.Range)
			}
		}

		if leaky.Factory.Spec.ScopeType.Scope == types.Ip {
			src.Value = &src.IP
		} else if leaky.Factory.Spec.ScopeType.Scope == types.Range {
			src.Value = &src.Range

			if leaky.Factory.Spec.ScopeType.RunTimeFilter != nil {
				retValue, err := exprhelpers.Run(leaky.Factory.Spec.ScopeType.RunTimeFilter, map[string]any{"evt": &evt}, leaky.logger, leaky.Factory.Spec.Debug)
				if err != nil {
					return srcs, fmt.Errorf("while running scope filter: %w", err)
				}

				value, ok := retValue.(string)
				if !ok {
					value = ""
				}

				src.Value = &value
			}
		}

		srcs[*src.Value] = src
	default:
		if leaky.Factory.Spec.ScopeType.RunTimeFilter == nil {
			return srcs, errors.New("empty scope information")
		}

		retValue, err := exprhelpers.Run(leaky.Factory.Spec.ScopeType.RunTimeFilter, map[string]any{"evt": &evt}, leaky.logger, leaky.Factory.Spec.Debug)
		if err != nil {
			return srcs, fmt.Errorf("while running scope filter: %w", err)
		}

		value, ok := retValue.(string)
		if !ok {
			value = ""
		}

		src.Value = &value
		src.Scope = new(string)
		*src.Scope = leaky.Factory.Spec.ScopeType.Scope
		srcs[*src.Value] = src
	}

	return srcs, nil
}

// EventsFromQueue iterates the queue to collect & prepare meta-datas from alert
func EventsFromQueue(queue *pipeline.Queue) []*models.Event {
	events := []*models.Event{}

	qEvents := queue.GetQueue()

	for idx := range qEvents {
		if qEvents[idx].Meta == nil {
			continue
		}

		meta := models.Meta{}
		// we want consistence
		skeys := make([]string, 0, len(qEvents[idx].Meta))
		for k := range qEvents[idx].Meta {
			skeys = append(skeys, k)
		}

		sort.Strings(skeys)

		for _, k := range skeys {
			v := qEvents[idx].Meta[k]
			subMeta := models.MetaItems0{Key: k, Value: v}
			meta = append(meta, &subMeta)
		}

		/*check which date to use*/
		ovflwEvent := models.Event{
			Meta: meta,
		}
		// either MarshaledTime is present and is extracted from log
		if qEvents[idx].MarshaledTime != "" {
			tmpTimeStamp := qEvents[idx].MarshaledTime
			ovflwEvent.Timestamp = &tmpTimeStamp
		} else if !qEvents[idx].Time.IsZero() { // or .Time has been set during parse as time.Now().UTC()
			ovflwEvent.Timestamp = new(string)

			raw, err := qEvents[idx].Time.MarshalText()
			if err != nil {
				log.Warningf("while serializing time '%s' : %s", qEvents[idx].Time.String(), err)
			} else {
				*ovflwEvent.Timestamp = string(raw)
			}
		} else {
			log.Warning("Event has no parsed time, no runtime timestamp")
		}

		events = append(events, &ovflwEvent)
	}

	return events
}

// alertFormatSource iterates over the queue to collect sources, and the events of each one
func alertFormatSource(leaky *Leaky, queue *pipeline.Queue) (map[string]models.Source, map[string]*pipeline.Queue, string, error) {
	var source_type string

	sources := make(map[string]models.Source)
	queues := make(map[string]*pipeline.Queue)

	log.Debugf("Formatting (%s) - scope Info : scope_type:%s / scope_filter:%s", leaky.Factory.Spec.Name, leaky.Factory.Spec.ScopeType.Scope, leaky.Factory.Spec.ScopeType.Filter)

	qEvents := queue.GetQueue()
	for idx := range qEvents {
		srcs, err := SourceFromEvent(qEvents[idx], leaky)
		if err != nil {
			return nil, nil, "", fmt.Errorf("while extracting scope from bucket %s: %w", leaky.Factory.Spec.Name, err)
		}

		for key, src := range srcs {
			if source_type == types.Undefined {
				source_type = *src.Scope
			}

			if *src.Scope != source_type {
				return nil, nil, "",
					fmt.Errorf("event has multiple source types : %s != %s", *src.Scope, source_type)
			}

			sources[key] = src

			if queues[key] == nil {
				queues[key] = pipeline.NewQueue(-1)
			}

			queues[key].Add(qEvents[idx])
		}
	}

	return sources, queues, source_type, nil
}

// NewAlert will generate a RuntimeAlert and its APIAlert(s) from a bucket that overflowed
func NewAlert(leaky *Leaky, queue *pipeline.Queue) (pipeline.RuntimeAlert, error) {
	var runtimeAlert pipeline.RuntimeAlert

	leaky.logger.Tracef("Overflow (start: %s, end: %s)", leaky.First_ts, leaky.Ovflw_ts)
	/*
		Craft the models.Alert that is going to be duplicated for each source
	*/
	start_at, err := leaky.First_ts.MarshalText()
	if err != nil {
		log.Warningf("failed to serialize start ts %s : %s", leaky.First_ts.String(), err)
	}

	stop_at, err := leaky.Ovflw_ts.MarshalText()
	if err != nil {
		log.Warningf("failed to serialize ovflw ts %s : %s", leaky.First_ts.String(), err)
	}

	capacity := int32(leaky.Factory.Spec.Capacity)
	EventsCount := int32(leaky.Total_count)
	leakSpeed := leaky.Factory.leakspeed.String()
	startAt := string(start_at)
	stopAt := string(stop_at)
	// the alert must own its strings: the factory is shared by every bucket of the
	// scenario, and the pointer can be written to by using a "target" expr (in a postoverflow or overflow reprocess)
	scenario := leaky.Factory.Spec.Name
	scenarioHash := leaky.Factory.scenarioHash
	scenarioVersion := leaky.Factory.Spec.ScenarioVersion
	simulated := leaky.Factory.Simulated
	apiAlert := models.Alert{
		Scenario:        &scenario,
		ScenarioHash:    &scenarioHash,
		ScenarioVersion: &scenarioVersion,
		Capacity:        &capacity,
		EventsCount:     &EventsCount,
		Leakspeed:       &leakSpeed,
		Message:         new(string),
		StartAt:         &startAt,
		StopAt:          &stopAt,
		Simulated:       &simulated,
		Kind:            types.CrowdsecAlertKind.String(),
	}

	if leaky.Factory == nil {
		return runtimeAlert, errors.New("leaky.BucketConfig is nil")
	}

	// give information about the bucket
	runtimeAlert.Mapkey = leaky.Mapkey

	// Get the sources from Leaky/Queue
	sources, queues, source_scope, err := alertFormatSource(leaky, queue)
	if err != nil {
		return runtimeAlert, fmt.Errorf("unable to collect sources from bucket: %w", err)
	}

	runtimeAlert.Sources = sources
	// Include source info in format string
	sourceStr := "UNKNOWN"
	if len(sources) > 1 {
		sourceStr = fmt.Sprintf("%d sources", len(sources))
	} else if len(sources) == 1 {
		for k := range sources {
			sourceStr = k
			break
		}
	}

	*apiAlert.Message = fmt.Sprintf("%s %s performed '%s' (%d events over %s) at %s", source_scope, sourceStr, leaky.Factory.Spec.Name, leaky.Total_count, leaky.Ovflw_ts.Sub(leaky.First_ts), leaky.Last_ts)
	// Get the events from Leaky/Queue
	apiAlert.Events = EventsFromQueue(queue)

	if len(sources) > 1 {
		runtimeAlert.SourceEvents = make(map[string][]*models.Event, len(queues))
		for key, sourceQueue := range queues {
			runtimeAlert.SourceEvents[key] = EventsFromQueue(sourceQueue)
		}
	}

	var warnings []error

	apiAlert.Meta, warnings = alertcontext.EventToContext(leaky.Queue.GetQueue())
	for _, w := range warnings {
		log.Warningf("while extracting context from bucket %s : %s", leaky.Factory.Spec.Name, w)
	}

	// Loop over the Sources and generate appropriate number of ApiAlerts
	for _, srcValue := range sources {
		newApiAlert := apiAlert
		srcCopy := srcValue
		newApiAlert.Source = &srcCopy

		//revive:disable-next-line:bool-literal-in-expr
		if v, ok := leaky.Factory.Spec.Labels["remediation"]; ok && v == true {
			newApiAlert.Remediation = true
		}

		if err := newApiAlert.Validate(strfmt.Default); err != nil {
			return runtimeAlert, fmt.Errorf("invalid generated alert: %w: %s", err, spew.Sdump(newApiAlert))
		}

		runtimeAlert.APIAlerts = append(runtimeAlert.APIAlerts, newApiAlert)
	}

	if len(runtimeAlert.APIAlerts) > 0 {
		runtimeAlert.Alert = &runtimeAlert.APIAlerts[0]
	}

	if leaky.Factory.Spec.Reprocess {
		runtimeAlert.Reprocess = true
	}

	return runtimeAlert, nil
}
