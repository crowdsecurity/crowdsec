package database

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
)

// newFileDBClient opens a client on an sqlite file, so that two clients on the same
// path behave like two LAPIs sharing one database.
func newFileDBClient(t *testing.T, path string) *Client {
	t.Helper()

	c, err := NewClient(t.Context(), &csconfig.DatabaseCfg{Type: "sqlite", DbPath: path}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	return c
}

func botAuthKeys(thumbprints ...string) []*webbotauth.Key {
	ret := make([]*webbotauth.Key, 0, len(thumbprints))
	for _, tp := range thumbprints {
		ret = append(ret, &webbotauth.Key{Thumbprint: tp, Raw: json.RawMessage(`{"kty":"OKP"}`)})
	}

	return ret
}

func createBotAuthDir(t *testing.T, c *Client, name string, keys ...string) {
	t.Helper()

	require.NoError(t, c.CreateBotAuthDirectory(t.Context(), BotAuthDirectoryInput{
		Name: name,
		URL:  "https://" + name + ".example/.well-known/http-message-signatures-directory",
	}, &webbotauth.Directory{ETag: "e0", MaxAge: time.Hour, Keys: botAuthKeys(keys...)}, time.Now()))
}

func thumbprints(dir *ent.BotAuthDirectory) []string {
	ret := []string{}
	for _, k := range dir.Edges.Keys {
		ret = append(ret, k.Thumbprint)
	}

	return ret
}

func TestBotAuthCreateGetDelete(t *testing.T) {
	ctx := t.Context()
	c := newFileDBClient(t, filepath.Join(t.TempDir(), "crowdsec.db"))

	createBotAuthDir(t, c, "b", "k2", "k1")
	createBotAuthDir(t, c, "a", "k3")

	dir, err := c.GetBotAuthDirectory(ctx, "b")
	require.NoError(t, err)
	require.Equal(t, "cscli", dir.Origin)
	require.Equal(t, []string{"k1", "k2"}, thumbprints(dir))

	dirs, err := c.ListBotAuthDirectories(ctx)
	require.NoError(t, err)
	require.Len(t, dirs, 2)
	require.Equal(t, "a", dirs[0].Name)

	tests := []struct {
		name string
		in   BotAuthDirectoryInput
	}{
		{"duplicate name", BotAuthDirectoryInput{Name: "a", URL: "https://other.example/d"}},
		{"duplicate url", BotAuthDirectoryInput{Name: "c", URL: dir.URL}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := c.CreateBotAuthDirectory(ctx, tc.in, &webbotauth.Directory{}, time.Now())
			require.ErrorContains(t, err, "already exists")
		})
	}

	_, err = c.GetBotAuthDirectory(ctx, "nope")
	require.ErrorIs(t, err, ItemNotFound)
	require.ErrorIs(t, c.DeleteBotAuthDirectory(ctx, "nope"), ItemNotFound)

	require.NoError(t, c.DeleteBotAuthDirectory(ctx, "b"))

	_, err = c.GetBotAuthDirectory(ctx, "b")
	require.ErrorIs(t, err, ItemNotFound)

	remaining, err := c.Ent.BotAuthKey.Query().All(ctx)
	require.NoError(t, err)
	require.Len(t, remaining, 1, "the deleted entry's keys go with it")
	require.Equal(t, "k3", remaining[0].Thumbprint)
}

func TestBotAuthCreateRollsBackOnKeyFailure(t *testing.T) {
	ctx := t.Context()
	c := newFileDBClient(t, filepath.Join(t.TempDir(), "crowdsec.db"))

	err := c.CreateBotAuthDirectory(ctx, BotAuthDirectoryInput{Name: "a", URL: "https://a.example/d"},
		&webbotauth.Directory{Keys: botAuthKeys("dup", "dup")}, time.Now())
	require.Error(t, err)

	_, err = c.GetBotAuthDirectory(ctx, "a")
	require.ErrorIs(t, err, ItemNotFound)
}

func TestSaveFetchResult(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)

	tests := []struct {
		name         string
		dir          *webbotauth.Directory
		fetchErr     error
		wantErr      bool
		wantKeys     []string
		wantEtag     string
		wantWarnings []string
		wantError    string
		wantSuccess  time.Time
		wantFetch    time.Time
		wantNext     time.Time
	}{
		{
			name:         "success replaces keys",
			dir:          &webbotauth.Directory{ETag: "e1", MaxAge: 2 * time.Hour, Warnings: []string{"w1"}, Keys: botAuthKeys("new")},
			wantKeys:     []string{"new"},
			wantEtag:     "e1",
			wantWarnings: []string{"w1"},
			wantSuccess:  t1,
			wantFetch:    t1,
			wantNext:     t1.Add(2 * time.Hour),
		},
		{
			name:        "success with no keys empties the entry",
			dir:         &webbotauth.Directory{ETag: "e1", MaxAge: 2 * time.Hour},
			wantKeys:    []string{},
			wantEtag:    "e1",
			wantSuccess: t1,
			wantFetch:   t1,
			wantNext:    t1.Add(2 * time.Hour),
		},
		{
			name:         "failed fetch keeps keys",
			fetchErr:     errors.New("boom"),
			wantKeys:     []string{"old1", "old2"},
			wantEtag:     "e0",
			wantWarnings: []string{"w0"},
			wantError:    "boom",
			wantSuccess:  t0,
			wantFetch:    t1,
			wantNext:     t1.Add(webbotauth.MinRefresh),
		},
		{
			name:         "not modified keeps keys",
			dir:          &webbotauth.Directory{NotModified: true, ETag: "e1", MaxAge: 3 * time.Hour},
			wantKeys:     []string{"old1", "old2"},
			wantEtag:     "e0",
			wantWarnings: []string{"w0"},
			wantSuccess:  t1,
			wantFetch:    t1,
			wantNext:     t1.Add(3 * time.Hour),
		},
		{
			// The old keys are deleted before the insert fails: only the rollback restores them.
			name:         "failure midway leaves old keys and status",
			dir:          &webbotauth.Directory{ETag: "e1", Keys: botAuthKeys("new", "new")},
			wantErr:      true,
			wantKeys:     []string{"old1", "old2"},
			wantEtag:     "e0",
			wantWarnings: []string{"w0"},
			wantSuccess:  t0,
			wantFetch:    t0,
			wantNext:     t0.Add(time.Hour),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			c := newFileDBClient(t, filepath.Join(t.TempDir(), "crowdsec.db"))

			err := c.CreateBotAuthDirectory(ctx, BotAuthDirectoryInput{Name: "a", URL: "https://a.example/d"},
				&webbotauth.Directory{ETag: "e0", MaxAge: time.Hour, Warnings: []string{"w0"}, Keys: botAuthKeys("old1", "old2")}, t0)
			require.NoError(t, err)

			dir, err := c.GetBotAuthDirectory(ctx, "a")
			require.NoError(t, err)

			err = c.SaveFetchResult(ctx, dir.ID, tc.dir, tc.fetchErr, t1)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			dir, err = c.GetBotAuthDirectory(ctx, "a")
			require.NoError(t, err)
			require.Equal(t, tc.wantKeys, thumbprints(dir))
			require.Equal(t, tc.wantEtag, dir.Etag)
			require.Equal(t, tc.wantWarnings, dir.Warnings)
			require.Equal(t, tc.wantError, dir.LastError)
			require.NotNil(t, dir.LastSuccessAt)
			require.True(t, tc.wantSuccess.Equal(*dir.LastSuccessAt), "last_success_at %s", dir.LastSuccessAt)
			require.True(t, tc.wantFetch.Equal(*dir.LastFetchAt), "last_fetch_at %s", dir.LastFetchAt)
			require.True(t, tc.wantNext.Equal(dir.NextRefreshAt), "next_refresh_at %s", dir.NextRefreshAt)
		})
	}

	t.Run("entry removed during the fetch", func(t *testing.T) {
		ctx := t.Context()
		c := newFileDBClient(t, filepath.Join(t.TempDir(), "crowdsec.db"))
		createBotAuthDir(t, c, "a")

		dir, err := c.GetBotAuthDirectory(ctx, "a")
		require.NoError(t, err)
		require.NoError(t, c.DeleteBotAuthDirectory(ctx, "a"))

		err = c.SaveFetchResult(ctx, dir.ID, &webbotauth.Directory{Keys: botAuthKeys("k")}, nil, time.Now())
		require.Error(t, err)

		n, err := c.Ent.BotAuthKey.Query().Count(ctx)
		require.NoError(t, err)
		require.Zero(t, n, "no orphan key")
	})
}

func setNextRefresh(t *testing.T, c *Client, name string, at time.Time) {
	t.Helper()

	dir, err := c.GetBotAuthDirectory(t.Context(), name)
	require.NoError(t, err)
	require.NoError(t, c.Ent.BotAuthDirectory.UpdateOne(dir).SetNextRefreshAt(at).Exec(t.Context()))
}

func claimAll(t *testing.T, c *Client, now, lease time.Time) []string {
	t.Helper()

	names := []string{}

	for {
		dir, err := c.ClaimNextDueRefresh(t.Context(), now, lease)
		require.NoError(t, err)

		if dir == nil {
			return names
		}

		names = append(names, dir.Name)
	}
}

func TestClaimNextDueRefresh(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "crowdsec.db")
	lapi1 := newFileDBClient(t, path)
	lapi2 := newFileDBClient(t, path)
	now := time.Now().UTC()

	createBotAuthDir(t, lapi1, "due1")
	createBotAuthDir(t, lapi1, "due2")
	createBotAuthDir(t, lapi1, "later")
	createBotAuthDir(t, lapi1, "expired")
	setNextRefresh(t, lapi1, "due1", now.Add(-2*time.Minute))
	setNextRefresh(t, lapi1, "due2", now.Add(-time.Minute))
	setNextRefresh(t, lapi1, "later", now.Add(time.Minute))
	setNextRefresh(t, lapi1, "expired", now.Add(-time.Minute))

	exp, err := lapi1.GetBotAuthDirectory(ctx, "expired")
	require.NoError(t, err)
	require.NoError(t, lapi1.Ent.BotAuthDirectory.UpdateOne(exp).SetExpiresAt(now.Add(-time.Second)).Exec(ctx))

	lease := now.Add(2 * time.Minute)

	first, err := lapi1.ClaimNextDueRefresh(ctx, now, lease)
	require.NoError(t, err)
	require.Equal(t, "due1", first.Name, "most overdue first")

	// Another LAPI never gets what is already claimed, and runs out.
	require.Equal(t, []string{"due2"}, claimAll(t, lapi2, now, lease))
	require.Empty(t, claimAll(t, lapi1, now, lease))
}

func TestClaimNextDueRefreshConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crowdsec.db")
	lapi1 := newFileDBClient(t, path)
	lapi2 := newFileDBClient(t, path)

	createBotAuthDir(t, lapi1, "a")

	// Repeated because a single round can serialize by luck and prove nothing.
	for round := range 20 {
		now := time.Now().UTC()
		setNextRefresh(t, lapi1, "a", now.Add(-time.Second))

		var (
			wg    sync.WaitGroup
			start = make(chan struct{})
			wins  [2]int
			errs  [2]error
		)

		for i, c := range []*Client{lapi1, lapi2} {
			wg.Go(func() {
				<-start

				dir, err := c.ClaimNextDueRefresh(t.Context(), now, now.Add(time.Minute))
				if dir != nil {
					wins[i] = 1
				}

				errs[i] = err
			})
		}

		close(start)
		wg.Wait()

		require.NoError(t, errs[0], "round %d", round)
		require.NoError(t, errs[1], "round %d", round)
		require.Equal(t, 1, wins[0]+wins[1], "round %d: exactly one LAPI must win", round)
	}
}

func TestUsableBotAuthDirectories(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	past, future := now.Unix()-60, now.Unix()+60
	expired, notExpired := now.Add(-time.Second), now.Add(time.Hour)

	key := func(mod func(*ent.BotAuthKey)) *ent.BotAuthKey {
		k := &ent.BotAuthKey{Thumbprint: "k", Supported: true}
		if mod != nil {
			mod(k)
		}

		return k
	}

	tests := []struct {
		name     string
		dir      ent.BotAuthDirectory
		key      *ent.BotAuthKey
		wantDir  bool
		wantKeys int
	}{
		{"plain key is usable", ent.BotAuthDirectory{}, key(nil), true, 1},
		{"inside nbf/exp window", ent.BotAuthDirectory{}, key(func(k *ent.BotAuthKey) { k.Nbf, k.Exp = &past, &future }), true, 1},
		{"not yet valid", ent.BotAuthDirectory{}, key(func(k *ent.BotAuthKey) { k.Nbf = &future }), true, 0},
		{"expired key", ent.BotAuthDirectory{}, key(func(k *ent.BotAuthKey) { k.Exp = &past }), true, 0},
		{"unsupported key", ent.BotAuthDirectory{}, key(func(k *ent.BotAuthKey) { k.Supported = false }), true, 0},
		{"unsigned key, signature required", ent.BotAuthDirectory{RequireSignedDirectory: true}, key(nil), true, 0},
		{"signed key, signature required", ent.BotAuthDirectory{RequireSignedDirectory: true}, key(func(k *ent.BotAuthKey) { k.DirectorySigned = true }), true, 1},
		{"expired entry", ent.BotAuthDirectory{ExpiresAt: &expired}, key(nil), false, 0},
		{"entry not yet expired", ent.BotAuthDirectory{ExpiresAt: &notExpired}, key(nil), true, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.dir
			dir.Edges.Keys = []*ent.BotAuthKey{tc.key}

			got := UsableBotAuthDirectories([]*ent.BotAuthDirectory{&dir}, now)
			if !tc.wantDir {
				require.Empty(t, got)
				return
			}

			require.Len(t, got, 1)
			require.Len(t, got[0].Edges.Keys, tc.wantKeys)
			require.Len(t, dir.Edges.Keys, 1, "input must not be modified")
		})
	}
}

// Times written by callers in another zone must still compare correctly: SQLite stores them as text.
func TestBotAuthTimesStoredInUTC(t *testing.T) {
	ctx := t.Context()
	c := newFileDBClient(t, filepath.Join(t.TempDir(), "crowdsec.db"))
	east := time.FixedZone("east", 5*3600)
	now := time.Now().In(east)

	createBotAuthDir(t, c, "dir")

	dir, err := c.GetBotAuthDirectory(ctx, "dir")
	require.NoError(t, err)
	// Failed an hour ago, so retried after MinRefresh: due by now.
	require.NoError(t, c.SaveFetchResult(ctx, dir.ID, nil, errors.New("boom"), now.Add(-time.Hour)))

	claimed, err := c.ClaimNextDueRefresh(ctx, now, now.Add(time.Minute))
	require.NoError(t, err)
	require.NotNil(t, claimed, "due a minute ago, whatever the caller's zone")
}
