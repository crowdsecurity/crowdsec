// Package store keeps the WAF's copy of the Web Bot Auth keys registered in LAPI.
package store

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

const (
	pollInterval = 60 * time.Second
	// First retry after a failure, doubling up to pollInterval: an empty store verifies nothing,
	// but a LAPI without this endpoint must not be polled every few seconds forever.
	retryInterval = 10 * time.Second
)

type Lister interface {
	List(ctx context.Context, opts apiclient.BotAuthListOpts, etag string) (*apiclient.BotAuthList, *apiclient.Response, error)
}

type snapshot struct {
	keys map[string]webbotauth.KeyMatch
}

// Store is read by every request and replaced whole on refresh, so readers never lock.
type Store struct {
	snap   atomic.Pointer[snapshot]
	etag   string
	logger *log.Entry
}

func New(logger *log.Entry) *Store {
	s := &Store{logger: logger}
	s.snap.Store(&snapshot{})

	return s
}

func lookupKey(dirURL, keyid string) string { return dirURL + " " + keyid }

func (s *Store) Lookup(dirURL, keyid string) (webbotauth.KeyMatch, bool) {
	m, ok := s.snap.Load().keys[lookupKey(dirURL, keyid)]
	return m, ok
}

func (s *Store) Empty() bool {
	return len(s.snap.Load().keys) == 0
}

func (s *Store) Refresh(ctx context.Context, l Lister) error {
	res, _, err := l.List(ctx, apiclient.BotAuthListOpts{UsableOnly: true}, s.etag)
	if err != nil {
		return err
	}

	if res.NotModified {
		return nil
	}

	s.snap.Store(s.build(res.Directories))
	s.etag = res.ETag

	return nil
}

func (s *Store) build(dirs models.BotAuthDirectories) *snapshot {
	snap := &snapshot{keys: map[string]webbotauth.KeyMatch{}}
	aliases := map[string]webbotauth.KeyMatch{}

	for _, d := range dirs {
		if d == nil || d.Name == nil || d.URL == nil {
			continue
		}

		entry := &webbotauth.Entry{Name: *d.Name, URL: *d.URL, Labels: d.Labels}

		for _, k := range d.Keys {
			raw, _ := json.Marshal(k.Jwk)

			key, _, err := webbotauth.ParseJWK(raw)
			if err != nil || key.Unsupported != "" {
				s.logger.Debugf("bot auth: skipping a key of %s: unusable", entry.Name)
				continue
			}

			m := webbotauth.KeyMatch{Entry: entry, Key: key, DirectorySigned: k.DirectorySigned != nil && *k.DirectorySigned}
			snap.keys[lookupKey(entry.URL, key.Thumbprint)] = m

			if key.KidIsAlias() {
				m.ViaKid = true
				aliases[lookupKey(entry.URL, key.Kid)] = m
			}
		}
	}

	// A kid label never shadows a thumbprint, which is what the spec requires keyid to be.
	for k, m := range aliases {
		if _, taken := snap.keys[k]; !taken {
			snap.keys[k] = m
		}
	}

	return snap
}

func retryDelay(failures int) time.Duration {
	return min(retryInterval<<min(failures, 3), pollInterval)
}

func (s *Store) Run(ctx context.Context, t *tomb.Tomb, l Lister) {
	failures := 0

	for {
		delay := pollInterval

		if err := s.Refresh(ctx, l); err != nil {
			// One warning per outage, not one per retry.
			if failures == 0 {
				s.logger.Warnf("bot auth: fetching keys from LAPI: %s", err)
			} else {
				s.logger.Debugf("bot auth: fetching keys from LAPI: %s", err)
			}

			delay = retryDelay(failures)
			failures++
		} else if failures > 0 {
			s.logger.Infof("bot auth: fetching keys from LAPI works again after %d failure(s)", failures)
			failures = 0
		}

		select {
		case <-t.Dying():
			return
		case <-time.After(delay):
		}
	}
}
