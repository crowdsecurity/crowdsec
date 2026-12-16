package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/go-cs-lib/version"

	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/metric"
	"github.com/crowdsecurity/crowdsec/pkg/fflag"
	csmetrics "github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

const (
	// The CAPI answers 413 above 6MiB, measured on the body *after* json escaping (it hands ours
	// to its backend inside a json string). Escaping inflates metrics payloads by ~18%, so
	// budgeting unescaped bytes at 4MiB keeps a fifth of the limit spare.
	usageMetricsBatchBytes = 4 * 1024 * 1024

	// also keeps the id list we mark as sent under the sqlite variable limit
	usageMetricsBatchRows = 256

	usageMetricsPageSize = 32

	// past that, the console has nothing useful left to do with a snapshot
	usageMetricsMaxAge = 24 * time.Hour

	// past that, an unchanged hub state is sent again, in case the CAPI lost it
	hubStateRefresh = 24 * time.Hour
)

// sentHubState is the hub state of a log processor last accepted by the CAPI.
type sentHubState struct {
	hash [sha256.Size]byte
	at   time.Time
}

func hubStateHash(items models.HubItems) [sha256.Size]byte {
	// map keys are sorted: the same state always hashes the same
	serialized, _ := json.Marshal(items)
	return sha256.Sum256(serialized)
}

// lpEnvelope is lpBaseMetrics without the hub state when the CAPI already has it: it is tens of
// kilobytes per log processor, and rarely changes.
func (a *apic) lpEnvelope(lp *ent.Machine) *models.LogProcessorsMetrics {
	met := lpBaseMetrics(lp)

	sent, ok := a.hubStates[met.Name]
	if ok && time.Since(sent.at) < hubStateRefresh && sent.hash == hubStateHash(met.HubItems) {
		met.HubItems = nil
	}

	return met
}

// rememberHubStates records the hub states the CAPI accepted.
func (a *apic) rememberHubStates(lps []*models.LogProcessorsMetrics) {
	now := time.Now()

	for _, lp := range lps {
		if lp.HubItems != nil {
			a.hubStates[lp.Name] = sentHubState{hash: hubStateHash(lp.HubItems), at: now}
		}
	}
}

type dbPayload struct {
	Metrics []*models.DetailedMetrics `json:"metrics"`
}

// usageMetricsBatch is one CAPI request worth of the backlog.
type usageMetricsBatch struct {
	metrics *models.AllMetrics
	// settled by this batch, whether the CAPI takes them or refuses them
	ids []int
	// cursor for the next batch
	lastID int
	// bytes counted against the budget
	size int
	// no rows were left behind it
	drained bool
}

func (b *usageMetricsBatch) empty() bool {
	return len(b.ids) == 0 && len(b.metrics.LogProcessors) == 0 && len(b.metrics.RemediationComponents) == 0
}

func newUsageMetricsBatch(lps map[string]*models.LogProcessorsMetrics, rcs map[string]*models.RemediationComponentsMetrics, ids []int, lastID int) *usageMetricsBatch {
	metrics := &models.AllMetrics{
		// force actual slices to avoid non existing fields in the json
		LogProcessors:         make([]*models.LogProcessorsMetrics, 0, len(lps)),
		RemediationComponents: make([]*models.RemediationComponentsMetrics, 0, len(rcs)),
	}

	// sorted, to keep the payload stable
	for _, name := range slices.Sorted(maps.Keys(lps)) {
		metrics.LogProcessors = append(metrics.LogProcessors, lps[name])
	}

	for _, name := range slices.Sorted(maps.Keys(rcs)) {
		metrics.RemediationComponents = append(metrics.RemediationComponents, rcs[name])
	}

	return &usageMetricsBatch{metrics: metrics, ids: ids, lastID: lastID}
}

// envelopeSize is what a source costs on top of its payloads: hub_items alone is tens of kilobytes.
func envelopeSize(v any) int {
	serialized, err := json.Marshal(v)
	if err != nil {
		return 0
	}

	return len(serialized)
}

func lpBaseMetrics(lp *ent.Machine) *models.LogProcessorsMetrics {
	hubItems := models.HubItems{}

	if lp.Hubstate != nil {
		// must carry over the hub state even if nothing is installed
		for itemType, items := range lp.Hubstate {
			hubItems[itemType] = []models.HubItem{}
			for _, item := range items {
				hubItems[itemType] = append(hubItems[itemType], models.HubItem{
					Name:    item.Name,
					Status:  item.Status,
					Version: item.Version,
				})
			}
		}
	}

	ret := &models.LogProcessorsMetrics{
		Datasources: lp.Datasources,
		// not null when the log processor predates features
		Features:   append([]string{}, lp.Features...),
		HubItems:   hubItems,
		LastUpdate: lp.UpdatedAt.UTC().Unix(),
		Name:       lp.MachineId,
	}

	if lp.LastPush != nil {
		ret.LastPush = lp.LastPush.UTC().Unix()
	}

	ret.Os = &models.OSversion{
		Name:    &lp.Osname,
		Family:  lp.Osfamily,
		Version: &lp.Osversion,
	}
	ret.FeatureFlags = strings.Split(lp.Featureflags, ",")
	ret.Version = &lp.Version
	ret.Metrics = make([]*models.DetailedMetrics, 0)

	return ret
}

func rcBaseMetrics(rc *ent.Bouncer) *models.RemediationComponentsMetrics {
	ret := &models.RemediationComponentsMetrics{
		Name: rc.Name,
		Type: rc.Type,
	}

	if rc.LastPull != nil {
		ret.LastPull = rc.LastPull.UTC().Unix()
	}

	ret.Os = &models.OSversion{
		Name:    &rc.Osname,
		Family:  rc.Osfamily,
		Version: &rc.Osversion,
	}
	ret.FeatureFlags = strings.Split(rc.Featureflags, ",")
	ret.Version = &rc.Version
	ret.Metrics = make([]*models.DetailedMetrics, 0)

	return ret
}

func (a *apic) lapiMetrics() *models.LapiMetrics {
	osName, osFamily, osVersion := version.DetectOS()

	ret := &models.LapiMetrics{
		ConsoleOptions: models.ConsoleOptions{
			strings.Join(a.consoleConfig.EnabledOptions(), ","),
		},
		Features: append([]string{}, a.features...),
	}

	ret.Os = &models.OSversion{
		Name:    &osName,
		Family:  osFamily,
		Version: &osVersion,
	}
	ret.Version = new(version.String())
	ret.FeatureFlags = fflag.Crowdsec.GetEnabledFeatures()
	ret.Metrics = []*models.DetailedMetrics{{
		Meta: &models.MetricsMeta{
			UtcNowTimestamp:   new(time.Now().UTC().Unix()),
			WindowSizeSeconds: new(int64(a.usageMetricsInterval.Seconds())),
		},
		Items: make([]*models.MetricsDetailItem, 0),
	}}

	return ret
}

// nextUsageMetricsBatch folds the rows after afterID into one request worth of metrics, so that
// neither the request nor our memory usage depends on the size of the backlog. Nil when drained.
func (a *apic) nextUsageMetricsBatch(ctx context.Context, afterID int, lps map[string]*ent.Machine, rcs map[string]*ent.Bouncer) (*usageMetricsBatch, error) {
	var (
		lpMetrics = make(map[string]*models.LogProcessorsMetrics)
		rcMetrics = make(map[string]*models.RemediationComponentsMetrics)
		ids       []int
		size      int
		drained   bool
	)

	lastID := afterID

readLoop:
	for len(ids) < usageMetricsBatchRows && size < a.usageMetricsBatchBytes {
		limit := min(usageMetricsPageSize, usageMetricsBatchRows-len(ids))

		rows, err := a.dbClient.GetUnsentMetrics(ctx, lastID, limit)
		if err != nil {
			return nil, err
		}

		for _, row := range rows {
			// a row over budget on its own would otherwise block everything queued behind it
			if len(ids) > 0 && size+len(row.Payload) > a.usageMetricsBatchBytes {
				break readLoop
			}

			// account for it first, or a row we choke on stays pending forever
			lastID = row.ID
			ids = append(ids, row.ID)
			size += len(row.Payload)

			payload := &dbPayload{}
			if err := json.Unmarshal([]byte(row.Payload), payload); err != nil {
				log.Errorf("unable to parse %s usage metrics from %s: %s", row.GeneratedType, row.GeneratedBy, err)
				continue
			}

			switch row.GeneratedType {
			case metric.GeneratedTypeLP:
				lp, ok := lps[row.GeneratedBy]
				if !ok {
					// the log processor is gone, nothing left to attach these to
					continue
				}

				met, ok := lpMetrics[row.GeneratedBy]
				if !ok {
					met = a.lpEnvelope(lp)
					lpMetrics[row.GeneratedBy] = met
					size += envelopeSize(met)
				}

				met.Metrics = append(met.Metrics, payload.Metrics...)
			case metric.GeneratedTypeRC:
				rc, ok := rcs[row.GeneratedBy]
				if !ok {
					continue
				}

				met, ok := rcMetrics[row.GeneratedBy]
				if !ok {
					met = rcBaseMetrics(rc)
					rcMetrics[row.GeneratedBy] = met
					size += envelopeSize(met)
				}

				met.Metrics = append(met.Metrics, payload.Metrics...)
			}
		}

		if len(rows) < limit {
			drained = true
			break
		}
	}

	if len(ids) == 0 {
		return nil, nil
	}

	if !drained {
		// a full batch can't tell whether it was the last one, and the last request must say so
		more, err := a.dbClient.GetUnsentMetrics(ctx, lastID, 1)
		if err != nil {
			return nil, err
		}

		drained = len(more) == 0
	}

	batch := newUsageMetricsBatch(lpMetrics, rcMetrics, ids, lastID)
	batch.size = size
	batch.drained = drained

	return batch, nil
}

// usageMetricsBatchRefused reports whether the CAPI turned us down over the body itself, in which
// case resending it is pointless. The listed statuses are about credentials, rate or route.
func usageMetricsBatchRefused(code int) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}

	return code >= http.StatusBadRequest && code < http.StatusInternalServerError
}

type usageMetricsResult int

const (
	usageMetricsAccepted usageMetricsResult = iota
	usageMetricsDropped
	usageMetricsRetryLater
)

// sendUsageMetricsBatch pushes one batch and settles its rows.
func (a *apic) sendUsageMetricsBatch(ctx context.Context, batch *usageMetricsBatch) usageMetricsResult {
	result := usageMetricsAccepted

	_, resp, err := a.apiClient.UsageMetrics.Add(ctx, batch.metrics)
	if err != nil {
		csmetrics.CapiErrors.WithLabelValues(csmetrics.CapiOperationMetrics).Inc()
		log.Errorf("unable to send usage metrics: %s", err)

		if resp == nil || resp.Response == nil {
			// most likely a transient network error, it will be retried later
			return usageMetricsRetryLater
		}

		if !usageMetricsBatchRefused(resp.Response.StatusCode) {
			return usageMetricsRetryLater
		}

		// drop it, or we resend it every run, bigger every time, until we run out of memory
		log.Errorf("dropping %d usage metrics refused by the CAPI (http code %d)", len(batch.ids), resp.Response.StatusCode)

		result = usageMetricsDropped
	}

	if len(batch.ids) == 0 {
		return result
	}

	if err := a.dbClient.MarkUsageMetricsAsSent(ctx, batch.ids); err != nil {
		log.Errorf("unable to mark usage metrics as sent: %s", err)
		return usageMetricsRetryLater
	}

	return result
}

// fillUsageMetricsBatch adds the sources not sent yet, without metrics, to the room left in
// batch, and forgets them. An empty batch takes one even if it is over budget on its own.
func (a *apic) fillUsageMetricsBatch(batch *usageMetricsBatch, unsentLPs map[string]*ent.Machine, unsentRCs map[string]*ent.Bouncer) {
	fits := func(met any) bool {
		n := envelopeSize(met)
		if !batch.empty() && batch.size+n > a.usageMetricsBatchBytes {
			return false
		}

		batch.size += n

		return true
	}

	for _, name := range slices.Sorted(maps.Keys(unsentLPs)) {
		met := a.lpEnvelope(unsentLPs[name])
		if !fits(met) {
			return
		}

		batch.metrics.LogProcessors = append(batch.metrics.LogProcessors, met)
		delete(unsentLPs, name)
	}

	for _, name := range slices.Sorted(maps.Keys(unsentRCs)) {
		met := rcBaseMetrics(unsentRCs[name])
		if !fits(met) {
			return
		}

		batch.metrics.RemediationComponents = append(batch.metrics.RemediationComponents, met)
		delete(unsentRCs, name)
	}
}

// pushUsageMetrics drains the pending usage metrics, one bounded batch per request, and reports
// every log processor and remediation component, so the console sees those without metrics too.
func (a *apic) pushUsageMetrics(ctx context.Context) {
	dropped, err := a.dbClient.MarkStaleUsageMetricsAsSent(ctx, time.Now().UTC().Add(-usageMetricsMaxAge))
	if err != nil {
		log.Errorf("unable to drop stale usage metrics: %s", err)
	} else if dropped > 0 {
		log.Warnf("dropped %d usage metrics older than %s", dropped, usageMetricsMaxAge)
	}

	machines, err := a.dbClient.ListMachines(ctx)
	if err != nil {
		log.Errorf("unable to get log processors: %s", err)
		return
	}

	bouncers, err := a.dbClient.ListBouncers(ctx)
	if err != nil {
		log.Errorf("unable to get remediation components: %s", err)
		return
	}

	lps := make(map[string]*ent.Machine, len(machines))
	for _, machine := range machines {
		lps[machine.MachineId] = machine
	}

	if a.hubStates == nil {
		a.hubStates = make(map[string]sentHubState)
	}

	// forget the log processors that are gone
	maps.DeleteFunc(a.hubStates, func(name string, _ sentHubState) bool {
		_, ok := lps[name]
		return !ok
	})

	rcs := make(map[string]*ent.Bouncer, len(bouncers))
	for _, bouncer := range bouncers {
		rcs[bouncer.Name] = bouncer
	}

	lapi := a.lapiMetrics()
	afterID := 0
	sent := 0

	// every source goes out once per push, with its metrics or without
	unsentLPs := maps.Clone(lps)
	unsentRCs := maps.Clone(rcs)

	// report progress even when the drain stops halfway
	defer func() {
		log.Infof("Sent %d usage metrics", sent)
	}()

	stopping := func() bool {
		select {
		case <-ctx.Done():
			return true
		case <-a.metricsTomb.Dying():
			return true
		default:
			return false
		}
	}

	// CAPI only takes the list of sources as complete once it has seen the whole batch
	var batchStartSec int64

	nothingLeft := func() bool {
		return len(unsentLPs) == 0 && len(unsentRCs) == 0
	}

	// false when the rest must wait for the next run
	send := func(batch *usageMetricsBatch, last bool) bool {
		if lapi != nil {
			batch.metrics.Lapi = lapi
			lapi = nil
		}

		if batchStartSec == 0 {
			batchStartSec = time.Now().UTC().Unix()
		}

		batch.metrics.BatchID = batchStartSec
		batch.metrics.LastInBatch = last

		switch a.sendUsageMetricsBatch(ctx, batch) {
		case usageMetricsRetryLater:
			return false
		case usageMetricsAccepted:
			sent += len(batch.ids)
			a.rememberHubStates(batch.metrics.LogProcessors)
		case usageMetricsDropped:
		}

		afterID = batch.lastID

		return true
	}

	for !stopping() {
		batch, err := a.nextUsageMetricsBatch(ctx, afterID, lps, rcs)
		if err != nil {
			log.Errorf("unable to get usage metrics: %s", err)
			return
		}

		if batch == nil {
			break
		}

		for _, lp := range batch.metrics.LogProcessors {
			delete(unsentLPs, lp.Name)
		}

		for _, rc := range batch.metrics.RemediationComponents {
			delete(unsentRCs, rc.Name)
		}

		if batch.drained {
			a.fillUsageMetricsBatch(batch, unsentLPs, unsentRCs)
		}

		last := batch.drained && nothingLeft()

		if !send(batch, last) || last {
			return
		}
	}

	// what the last batch had no room for, or everything when nothing was pending
	for !stopping() {
		batch := newUsageMetricsBatch(nil, nil, nil, afterID)
		a.fillUsageMetricsBatch(batch, unsentLPs, unsentRCs)

		// only if rows vanished since we saw them: better no last request than an empty one
		if batch.empty() && lapi == nil {
			return
		}

		last := nothingLeft()

		if !send(batch, last) || last {
			return
		}
	}
}

func (a *apic) fetchMachineIDs(ctx context.Context) ([]string, error) {
	machines, err := a.dbClient.ListMachines(ctx)
	if err != nil {
		return nil, err
	}

	ret := make([]string, len(machines))
	for i, machine := range machines {
		ret[i] = machine.MachineId
	}
	// sorted slices are required for the slices.Equal comparison
	slices.Sort(ret)

	return ret, nil
}

// SendUsageMetrics pushes the usage metrics to CAPI until metricsTomb dies.
//
// They are sent at start, then at the randomized usageMetricsIntervalFirst, then at regular
// usageMetricsInterval (longer when not enrolled). A change in the list of machines, or an
// enrollment, triggers an immediate send, so that the console doesn't wait a full interval to
// show it.
func (a *apic) SendUsageMetrics(ctx context.Context) {
	// intervals must always be > 0
	intervals := []time.Duration{time.Millisecond, a.usageMetricsIntervalFirst, a.usageMetricsInterval}

	log.Infof("Start sending usage metrics to CrowdSec Central API (interval: %s once, then %s)",
		intervals[1].Round(time.Second), intervals[2])

	count := -1
	nextInterval := func() time.Duration {
		if count < len(intervals)-1 {
			count++
		}

		return intervals[count]
	}

	machineIDs := []string{}

	reloadMachineIDs := func() {
		ids, err := a.fetchMachineIDs(ctx)
		if err != nil {
			log.Debugf("unable to get machines (%s), will retry", err)
			return
		}

		machineIDs = ids
	}

	reloadMachineIDs()

	wasEnrolled, _ := a.enrollment()

	checkTicker := time.NewTicker(a.usageMetricsCheckInterval)
	defer checkTicker.Stop()

	ticker := time.NewTicker(nextInterval())
	defer ticker.Stop()

	for {
		select {
		case <-a.metricsTomb.Dying():
			return
		case <-checkTicker.C:
			oldIDs := machineIDs

			reloadMachineIDs()

			if !slices.Equal(oldIDs, machineIDs) {
				log.Infof("capi usage metrics: machines changed, immediate send")
				ticker.Reset(time.Millisecond)
			}

			if enrolled, _ := a.enrollment(); enrolled && !wasEnrolled {
				wasEnrolled = true

				// NewAPIC picks the interval from a token that can predate the enrollment
				if a.usageMetricsInterval == usageMetricsIntervalUnenrolled {
					a.usageMetricsInterval = usageMetricsInterval
					intervals[1], intervals[2] = a.usageMetricsInterval, a.usageMetricsInterval
				}

				log.Infof("capi usage metrics: instance is enrolled, immediate send, then every %s", intervals[2])
				ticker.Reset(time.Millisecond)
			}
		case <-ticker.C:
			ticker.Stop()
			a.pushUsageMetrics(ctx)
			ticker.Reset(nextInterval())
		}
	}
}
