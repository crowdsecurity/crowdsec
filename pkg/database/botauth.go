package database

import (
	"context"
	"fmt"
	"time"

	"entgo.io/ent/dialect/sql/sqlgraph"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/botauthdirectory"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/botauthkey"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/predicate"
)

type BotAuthDirectoryInput struct {
	Name                   string
	URL                    string
	Labels                 []string
	Description            string
	Origin                 string // defaults to "cscli"
	RequireSignedDirectory bool
	ExpiresAt              *time.Time
}

func botAuthNotFound(name string) error {
	return fmt.Errorf("bot auth directory '%s': %w", name, ItemNotFound)
}

func botAuthKeysByThumbprint(q *ent.BotAuthKeyQuery) {
	q.Order(ent.Asc(botauthkey.FieldThumbprint))
}

// withTx commits fn's writes, or rolls them all back if fn fails.
func (c *Client) withTx(ctx context.Context, what string, fn func(tx *ent.Tx) error) error {
	tx, err := c.Ent.Tx(ctx)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}

	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing %s: %w", what, err)
	}

	return nil
}

// One transaction, so a failed key insert leaves no keyless entry behind.
func (c *Client) CreateBotAuthDirectory(ctx context.Context, in BotAuthDirectoryInput, fetched *webbotauth.Directory, now time.Time) error {
	return c.withTx(ctx, "bot auth directory", func(tx *ent.Tx) error {
		create := tx.BotAuthDirectory.Create().
			SetName(in.Name).
			SetURL(in.URL).
			SetLabels(in.Labels).
			SetDescription(in.Description).
			SetRequireSignedDirectory(in.RequireSignedDirectory)

		if in.ExpiresAt != nil {
			create.SetExpiresAt(in.ExpiresAt.UTC())
		}

		if in.Origin != "" {
			create.SetOrigin(in.Origin)
		}

		dir, err := create.Save(ctx)
		if err != nil {
			if sqlgraph.IsUniqueConstraintError(err) {
				return fmt.Errorf("bot auth directory '%s' or url '%s' already exists", in.Name, in.URL)
			}

			return fmt.Errorf("creating bot auth directory: %w", err)
		}

		return saveFetchResult(ctx, tx, dir.ID, fetched, nil, now)
	})
}

func (c *Client) GetBotAuthDirectory(ctx context.Context, name string) (*ent.BotAuthDirectory, error) {
	dir, err := c.Ent.BotAuthDirectory.Query().
		Where(botauthdirectory.NameEQ(name)).
		WithKeys(botAuthKeysByThumbprint).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, botAuthNotFound(name)
		}

		return nil, fmt.Errorf("querying bot auth directory: %w", err)
	}

	return dir, nil
}

// The order is fixed so the API body, and therefore its ETag, only changes when the data does.
func (c *Client) ListBotAuthDirectories(ctx context.Context) ([]*ent.BotAuthDirectory, error) {
	dirs, err := c.Ent.BotAuthDirectory.Query().
		Order(ent.Asc(botauthdirectory.FieldName)).
		WithKeys(botAuthKeysByThumbprint).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing bot auth directories: %w", err)
	}

	return dirs, nil
}

func (c *Client) DeleteBotAuthDirectory(ctx context.Context, name string) error {
	n, err := c.Ent.BotAuthDirectory.Delete().Where(botauthdirectory.NameEQ(name)).Exec(ctx)
	if err != nil {
		return fmt.Errorf("deleting bot auth directory: %w", err)
	}

	if n == 0 {
		return botAuthNotFound(name)
	}

	return nil
}

func (c *Client) SaveFetchResult(ctx context.Context, id int, dir *webbotauth.Directory, fetchErr error, now time.Time) error {
	return c.withTx(ctx, "fetch result", func(tx *ent.Tx) error {
		return saveFetchResult(ctx, tx, id, dir, fetchErr, now)
	})
}

// The directory row is updated first, so an entry removed meanwhile fails before any key is written.
func saveFetchResult(ctx context.Context, tx *ent.Tx, id int, dir *webbotauth.Directory, fetchErr error, now time.Time) error {
	now = now.UTC()
	// A 304 keeps the keys and warnings, only the status moves.
	replaceKeys := fetchErr == nil && !dir.NotModified

	upd := tx.BotAuthDirectory.UpdateOneID(id).SetLastFetchAt(now)

	if fetchErr != nil {
		// A failed fetch never evicts keys: they stay until their own exp.
		// It is retried after the minimum interval, as the draft's C.5 asks.
		upd.SetLastError(fetchErr.Error()).SetNextRefreshAt(now.Add(webbotauth.MinRefresh))
	} else {
		upd.SetLastSuccessAt(now).ClearLastError().SetNextRefreshAt(now.Add(dir.MaxAge))
	}

	if replaceKeys {
		upd.SetEtag(dir.ETag).SetWarnings(dir.Warnings)
	}

	if err := upd.Exec(ctx); err != nil {
		return fmt.Errorf("updating bot auth directory status: %w", err)
	}

	if !replaceKeys {
		return nil
	}

	if _, err := tx.BotAuthKey.Delete().Where(botauthkey.DirectoryIDEQ(id)).Exec(ctx); err != nil {
		return fmt.Errorf("deleting old bot auth keys: %w", err)
	}

	builders := make([]*ent.BotAuthKeyCreate, 0, len(dir.Keys))
	for _, k := range dir.Keys {
		builders = append(builders, tx.BotAuthKey.Create().
			SetDirectoryID(id).
			SetThumbprint(k.Thumbprint).
			SetJwk(string(k.Raw)).
			SetNillableNbf(k.NotBefore).
			SetNillableExp(k.Expires).
			SetDirectorySigned(dir.Signed[k.Thumbprint]).
			SetSupported(k.Unsupported == ""))
	}

	if err := tx.BotAuthKey.CreateBulk(builders...).Exec(ctx); err != nil {
		return fmt.Errorf("inserting bot auth keys: %w", err)
	}

	return nil
}

// ClaimNextDueRefresh leases the next directory due at now, or returns nil. The claim only
// succeeds while the entry is still due, so LAPIs sharing the database never claim the same one.
func (c *Client) ClaimNextDueRefresh(ctx context.Context, now, leaseUntil time.Time) (*ent.BotAuthDirectory, error) {
	// SQLite compares times as text: an offset other than UTC would sort wrongly.
	now, leaseUntil = now.UTC(), leaseUntil.UTC()

	due := []predicate.BotAuthDirectory{
		botauthdirectory.NextRefreshAtLT(now),
		botauthdirectory.Or(botauthdirectory.ExpiresAtIsNil(), botauthdirectory.ExpiresAtGT(now)),
	}

	for {
		dir, err := c.Ent.BotAuthDirectory.Query().
			Where(due...).
			Order(ent.Asc(botauthdirectory.FieldNextRefreshAt)).
			First(ctx)

		switch {
		case ent.IsNotFound(err):
			return nil, nil
		case err != nil:
			return nil, fmt.Errorf("querying due bot auth directories: %w", err)
		}

		n, err := c.Ent.BotAuthDirectory.Update().
			Where(append(due, botauthdirectory.IDEQ(dir.ID))...).
			SetNextRefreshAt(leaseUntil).
			Save(ctx)
		if err != nil {
			return nil, fmt.Errorf("claiming bot auth directory %d: %w", dir.ID, err)
		}

		// Lost to another LAPI, which moved it out of the due set: try the next one.
		if n == 1 {
			return dir, nil
		}
	}
}

// The WAF does no lifecycle logic: everything it must not use is filtered here.
func UsableBotAuthDirectories(dirs []*ent.BotAuthDirectory, now time.Time) []*ent.BotAuthDirectory {
	nowSec := now.Unix()
	out := make([]*ent.BotAuthDirectory, 0, len(dirs))

	for _, d := range dirs {
		if d.ExpiresAt != nil && !d.ExpiresAt.After(now) {
			continue
		}

		keys := make([]*ent.BotAuthKey, 0, len(d.Edges.Keys))

		for _, k := range d.Edges.Keys {
			switch {
			case !k.Supported,
				d.RequireSignedDirectory && !k.DirectorySigned,
				k.Nbf != nil && nowSec < *k.Nbf,
				k.Exp != nil && nowSec >= *k.Exp:
				continue
			}

			keys = append(keys, k)
		}

		cp := *d
		cp.Edges.Keys = keys
		out = append(out, &cp)
	}

	return out
}
