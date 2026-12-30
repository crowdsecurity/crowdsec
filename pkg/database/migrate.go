package database

import (
	"context"
	"time"

	atlas "ariga.io/atlas/sql/schema"
	entschema "entgo.io/ent/dialect/sql/schema"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/database/ent/migrate"
)

const (
	schemaCreateAttempts = 10
	schemaCreatePause    = 500 * time.Millisecond
)

// createSchema retries because LAPIs sharing a database can plan the same changes
// when they start together. The losers fail, then plan again from the updated schema.
// On MySQL the changes are applied one by one, so the pause lets the winner finish.
func createSchema(ctx context.Context, schema *migrate.Schema, logger log.FieldLogger, attempts int, opts ...entschema.MigrateOption) error {
	for attempt := 1; attempt < attempts; attempt++ {
		err := schema.Create(ctx, opts...)
		if err == nil || ctx.Err() != nil {
			return err
		}

		logger.Warnf("schema migration failed (attempt %d/%d), retrying: %s", attempt, attempts, err)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(schemaCreatePause):
		}
	}

	return schema.Create(ctx, opts...)
}

// dropLegacyIndex drops an index that is no longer part of the ent schema.
//
// Schema.Create() never emits DropIndex on its own, and the WithDropIndex option
// that would enable it is too broad: it removes every index missing from the ent
// schema, including ones an operator added by hand. Diff hooks wrap the default
// filter, so the change can be put back for one named index only.
func dropLegacyIndex(table, index string) entschema.MigrateOption {
	return entschema.WithDiffHook(func(next entschema.Differ) entschema.Differ {
		return entschema.DiffFunc(func(current, desired *atlas.Schema) ([]atlas.Change, error) {
			t, ok := current.Table(table)
			if !ok {
				return next.Diff(current, desired)
			}

			// Look the index up before calling Diff(): on MySQL, it removes the
			// indexes that support a foreign key from the current schema.
			idx, ok := t.Index(index)
			if !ok {
				return next.Diff(current, desired)
			}

			changes, err := next.Diff(current, desired)
			if err != nil {
				return nil, err
			}

			drop := &atlas.DropIndex{I: idx}

			// Fold into the table's pending changes when there are some, so the
			// drop and the replacement index are planned together.
			for _, c := range changes {
				if m, ok := c.(*atlas.ModifyTable); ok && m.T.Name == table {
					m.Changes = append(m.Changes, drop)
					return changes, nil
				}
			}

			return append(changes, &atlas.ModifyTable{T: t, Changes: []atlas.Change{drop}}), nil
		})
	})
}
