package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	atlas "ariga.io/atlas/sql/schema"
	entschema "entgo.io/ent/dialect/sql/schema"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
)

func TestDecisionIndexMigration(t *testing.T) {
	tests := []struct {
		name               string
		columns            string
		replacement        string
		replacementColumns string
	}{
		{"decision_value", "value", "decision_value_type_scope_until_simulated", "value,type,scope,until,simulated"},
		{"decision_value_type_scope_until", "value, type, scope, until", "decision_value_type_scope_until_simulated", "value,type,scope,until,simulated"},
		{"decision_alert_decisions", "alert_decisions", "decision_alert_decisions_origin", "alert_decisions,origin"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			config := &csconfig.DatabaseCfg{Type: "sqlite", DbPath: filepath.Join(t.TempDir(), "test.db")}
			c, err := NewClient(ctx, config, nil)
			require.NoError(t, err)
			d, err := c.Ent.Decision.Create().
				SetUntil(time.Now().UTC().Truncate(time.Second)).
				SetScenario("test/index-migration").
				SetType("ban").
				SetScope("Ip").
				SetValue("192.0.2.1").
				SetOrigin("crowdsec").
				SetSimulated(true).
				Save(ctx)
			require.NoError(t, err)
			require.NoError(t, c.Close())

			typ, _, err := config.ConnectionDialect()
			require.NoError(t, err)
			dsn, err := config.ConnectionString()
			require.NoError(t, err)
			db, err := sql.Open(typ, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })

			for _, query := range []string{
				"DROP INDEX " + tc.replacement,
				"CREATE INDEX " + tc.name + " ON decisions (" + tc.columns + ")",
				"CREATE INDEX operator_decision_scenario ON decisions (scenario)",
			} {
				_, err := db.ExecContext(ctx, query)
				require.NoError(t, err)
			}

			for range 2 {
				c, err := NewClient(ctx, config, nil)
				require.NoError(t, err)
				got, err := c.Ent.Decision.Get(ctx, d.ID)
				require.NoError(t, err)
				require.Equal(t, d.Value, got.Value)
				require.Equal(t, d.Until, got.Until)
				require.True(t, got.Simulated)
				require.NoError(t, c.Close())

				var count int
				err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?", tc.name).Scan(&count)
				require.NoError(t, err)
				require.Zero(t, count)
				err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN (?, 'operator_decision_scenario')", tc.replacement).Scan(&count)
				require.NoError(t, err)
				require.Equal(t, 2, count)
				var columns string
				err = db.QueryRowContext(ctx, "SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_index_info(?) ORDER BY seqno)", tc.replacement).Scan(&columns)
				require.NoError(t, err)
				require.Equal(t, tc.replacementColumns, columns)
			}
		})
	}
}

// On MySQL, Diff() hides the indexes that support a foreign key. Do the same on SQLite.
func TestDropLegacyIndexHiddenByDiff(t *testing.T) {
	ctx := t.Context()
	config := &csconfig.DatabaseCfg{Type: "sqlite", DbPath: filepath.Join(t.TempDir(), "test.db")}
	c, err := NewClient(ctx, config, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close()) })

	typ, _, err := config.ConnectionDialect()
	require.NoError(t, err)
	dsn, err := config.ConnectionString()
	require.NoError(t, err)
	db, err := sql.Open(typ, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	_, err = db.ExecContext(ctx, "CREATE INDEX decision_alert_decisions ON decisions (alert_decisions)")
	require.NoError(t, err)

	hide := entschema.WithDiffHook(func(next entschema.Differ) entschema.Differ {
		return entschema.DiffFunc(func(current, desired *atlas.Schema) ([]atlas.Change, error) {
			table, ok := current.Table("decisions")
			require.True(t, ok)
			table.Indexes = slices.DeleteFunc(slices.Clone(table.Indexes), func(i *atlas.Index) bool {
				return i.Name == "decision_alert_decisions"
			})
			return next.Diff(current, desired)
		})
	})
	require.NoError(t, c.Ent.Schema.Create(ctx, dropLegacyIndex("decisions", "decision_alert_decisions"), hide))

	var count int
	err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE name = 'decision_alert_decisions'").Scan(&count)
	require.NoError(t, err)
	require.Zero(t, count)
}

// Another LAPI migrates the database after the changes are planned, before they are applied.
func TestCreateSchemaRetry(t *testing.T) {
	for _, attempts := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d attempts", attempts), func(t *testing.T) {
			ctx := t.Context()
			config := &csconfig.DatabaseCfg{Type: "sqlite", DbPath: filepath.Join(t.TempDir(), "test.db")}
			c, err := NewClient(ctx, config, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, c.Close()) })

			typ, _, err := config.ConnectionDialect()
			require.NoError(t, err)
			dsn, err := config.ConnectionString()
			require.NoError(t, err)
			db, err := sql.Open(typ, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })

			_, err = db.ExecContext(ctx, "DROP INDEX decision_alert_decisions_origin")
			require.NoError(t, err)

			plans := 0
			otherLAPI := entschema.WithDiffHook(func(next entschema.Differ) entschema.Differ {
				return entschema.DiffFunc(func(current, desired *atlas.Schema) ([]atlas.Change, error) {
					changes, err := next.Diff(current, desired)

					plans++
					if plans == 1 {
						other, err := NewClient(ctx, config, nil)
						require.NoError(t, err)
						require.NoError(t, other.Close())
					}

					return changes, err
				})
			})

			err = createSchema(ctx, c.Ent.Schema, c.Log, attempts, otherLAPI)
			require.Equal(t, attempts, plans)

			if attempts == 1 {
				require.ErrorContains(t, err, "already exists")
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestCreateSchemaCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	config := &csconfig.DatabaseCfg{Type: "sqlite", DbPath: filepath.Join(t.TempDir(), "test.db")}
	c, err := NewClient(ctx, config, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close()) })

	plans := 0
	fail := entschema.WithDiffHook(func(entschema.Differ) entschema.Differ {
		return entschema.DiffFunc(func(_, _ *atlas.Schema) ([]atlas.Change, error) {
			plans++

			cancel()

			return nil, errors.New("failed")
		})
	})

	require.Error(t, createSchema(ctx, c.Ent.Schema, c.Log, schemaCreateAttempts, fail))
	require.Equal(t, 1, plans)
}
