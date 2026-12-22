package apiserver

import (
	"context"
	"net/http"
	"time"

	"github.com/go-co-op/gocron/v2"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/logging"
)

const (
	botAuthRefreshTick = 30 * time.Second
	// The lease outlives the fetch, so a LAPI that dies mid-fetch only delays the next one.
	botAuthLease = webbotauth.FetchTimeout + 30*time.Second
)

type botAuthRefresher struct {
	db     *database.Client
	client *http.Client
	logger *log.Entry
}

// startBotAuthRefresher runs whether or not CAPI is configured: directories are local.
func startBotAuthRefresher(ctx context.Context, db *database.Client, logger *log.Entry) (gocron.Scheduler, error) {
	r := &botAuthRefresher{db: db, client: http.DefaultClient, logger: logger}

	scheduler, err := gocron.NewScheduler(
		gocron.WithLocation(time.UTC),
		gocron.WithLogger(logging.GoCronLoggerAdapter{Logger: logger}),
	)
	if err != nil {
		return nil, err
	}

	if _, err := scheduler.NewJob(
		gocron.DurationJob(botAuthRefreshTick),
		gocron.NewTask(r.refreshDue, ctx),
		gocron.WithSingletonMode(gocron.LimitModeReschedule),
	); err != nil {
		return nil, err
	}

	scheduler.Start()

	return scheduler, nil
}

// A fixed tick-start now keeps a directory whose save failed from being claimed again in this tick.
func (r *botAuthRefresher) refreshDue(ctx context.Context) {
	now := time.Now()

	for ctx.Err() == nil {
		d, err := r.db.ClaimNextDueRefresh(ctx, now, time.Now().Add(botAuthLease))
		if err != nil {
			r.logger.Errorf("claiming a directory to refresh: %s", err)
			return
		}

		if d == nil {
			return
		}

		fetchedAt := time.Now()
		dir, err := webbotauth.Fetch(ctx, r.client, d.URL, d.Etag, fetchedAt)

		if err != nil {
			r.logger.Warnf("refreshing %s: %s", d.Name, err)
		} else {
			for _, w := range dir.Warnings {
				r.logger.Warnf("%s: %s", d.Name, w)
			}
		}

		if err := r.db.SaveFetchResult(ctx, d.ID, dir, err, fetchedAt); err != nil {
			r.logger.Errorf("saving refresh of %s: %s", d.Name, err)
		}
	}
}
