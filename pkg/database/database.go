package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	entsql "entgo.io/ent/dialect/sql"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/logging"
)

// DefaultBlocklistRefreshMargin covers one default blocklist pull interval (2h) plus the
// 15m safety margin ShouldForcePullBlocklist uses.
const DefaultBlocklistRefreshMargin = 2*time.Hour + 15*time.Minute

type Client struct {
	Ent     *ent.Client
	Log     logging.ExtLogger
	Type    string
	WalMode *bool
	// imports hold the read lock; the flush job takes it exclusively.
	flushGuard       sync.RWMutex
	decisionBulkSize int
	// BlocklistRefreshMargin is the minimum lifetime left for an existing blocklist decision
	// to be kept by UpdateCommunityBlocklist instead of being refreshed.
	BlocklistRefreshMargin time.Duration
}

// PauseFlush pauses the alert flush job until the returned function is called.
func (c *Client) PauseFlush() func() {
	c.flushGuard.RLock()
	return c.flushGuard.RUnlock
}

// TryFlushLock acquires the flush lock without blocking, returning false if an
// import is in progress. On success, release with FlushUnlock.
func (c *Client) TryFlushLock() bool {
	return c.flushGuard.TryLock()
}

func (c *Client) FlushUnlock() {
	c.flushGuard.Unlock()
}

func getEntDriver(dbtype string, dbdialect string, dsn string, config *csconfig.DatabaseCfg) (*entsql.Driver, error) {
	db, err := sql.Open(dbtype, dsn)
	if err != nil {
		return nil, err
	}

	if config.MaxOpenConns == 0 {
		config.MaxOpenConns = csconfig.DEFAULT_MAX_OPEN_CONNS
	}

	db.SetMaxOpenConns(config.MaxOpenConns)
	drv := entsql.OpenDB(dbdialect, db)

	return drv, nil
}

func NewClient(ctx context.Context, config *csconfig.DatabaseCfg, logger *log.Entry) (*Client, error) {
	var client *ent.Client

	if logger == nil {
		logger = log.StandardLogger().WithFields(nil)
	}

	if config == nil {
		return nil, errors.New("DB config is empty")
	}

	entLogger := logger.WithField("context", "ent")
	entOpt := ent.Log(entLogger.Debug)

	typ, dia, err := config.ConnectionDialect()
	if err != nil {
		return nil, err // unsupported database caught here
	}

	if config.Type == "sqlite" && config.DbPath != ":memory:" {
		/*if it's the first startup, we want to touch and chmod file*/
		if _, err = os.Stat(config.DbPath); os.IsNotExist(err) {
			f, err := os.OpenFile(config.DbPath, os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				return nil, fmt.Errorf("failed to create SQLite database file %q: %w", config.DbPath, err)
			}

			if err := f.Close(); err != nil {
				return nil, fmt.Errorf("failed to create SQLite database file %q: %w", config.DbPath, err)
			}
		}
		// Always try to set permissions to simplify a bit the code for windows (as the permissions set by OpenFile will be garbage)
		if err = setFilePerm(config.DbPath, 0o640); err != nil {
			return nil, fmt.Errorf("unable to set perms on %s: %w", config.DbPath, err)
		}
	}

	dbConnectionString, err := config.ConnectionString()
	if err != nil {
		return nil, fmt.Errorf("failed to generate DB connection string: %w", err)
	}

	drv, err := getEntDriver(typ, dia, dbConnectionString, config)
	if err != nil {
		return nil, fmt.Errorf("failed opening connection to %s: %w", config.Type, err)
	}

	client = ent.NewClient(ent.Driver(drv), entOpt)

	if config.LogLevel >= log.DebugLevel {
		logger.Debugf("Enabling request debug")

		client = client.Debug()
	}

	// report connection errors before trying to migrate
	if err = drv.DB().PingContext(ctx); err != nil {
		return nil, fmt.Errorf("failed to connect to the %s database: %w", config.Type, err)
	}

	attempts := schemaCreateAttempts
	if config.Type == "sqlite" {
		attempts = 1 // not shared between LAPIs, and it already waits for locks
	}

	if err = createSchema(ctx, client.Schema, logger, attempts,
		dropLegacyIndex("decisions", "decision_value"),
		dropLegacyIndex("decisions", "decision_value_type_scope_until"),
		dropLegacyIndex("decisions", "decision_alert_decisions"),
	); err != nil {
		return nil, fmt.Errorf("failed creating schema resources: %w", err)
	}

	return &Client{
		Ent:                    client,
		Log:                    logger,
		Type:                   config.Type,
		WalMode:                config.UseWal,
		decisionBulkSize:       config.DecisionBulkSize,
		BlocklistRefreshMargin: DefaultBlocklistRefreshMargin,
	}, nil
}

func (c *Client) Close() error {
	return c.Ent.Close()
}
