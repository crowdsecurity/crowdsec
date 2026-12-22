package apiserver

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/database"
)

func TestBotAuthRefresher(t *testing.T) {
	chatgpt, err := os.ReadFile("../appsec/webbotauth/testdata/chatgpt.json")
	require.NoError(t, err)

	var hits sync.Map // path -> *atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := hits.LoadOrStore(r.URL.Path, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)

		w.Header().Set("Content-Type", webbotauth.DirectoryMediaType)
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write(chatgpt)
	}))
	t.Cleanup(srv.Close)

	ctx := t.Context()
	lapi := SetupLAPITest(t, ctx)
	db := lapi.DBClient

	for _, name := range []string{"chatgpt", "other"} {
		require.NoError(t, db.CreateBotAuthDirectory(ctx, database.BotAuthDirectoryInput{
			Name: name,
			URL:  srv.URL + "/" + name + webbotauth.WellKnownPath,
		}, &webbotauth.Directory{}, time.Now().Add(-time.Second)))
	}

	r := &botAuthRefresher{db: db, client: srv.Client(), logger: log.WithField("test", "refresher")}

	// Returning at all shows the loop ends once nothing is due.
	r.refreshDue(ctx)

	for _, name := range []string{"chatgpt", "other"} {
		n, ok := hits.Load("/" + name + webbotauth.WellKnownPath)
		require.True(t, ok, "%s fetched", name)
		require.Equal(t, int32(1), n.(*atomic.Int32).Load(), "%s fetched once per tick", name)
	}

	dir, err := db.GetBotAuthDirectory(ctx, "chatgpt")
	require.NoError(t, err)
	require.NotEmpty(t, dir.Edges.Keys)
	require.NotNil(t, dir.LastSuccessAt)
	require.Empty(t, dir.LastError)
	require.WithinDuration(t, time.Now().Add(time.Hour), dir.NextRefreshAt, time.Minute, "next refresh follows max-age")

	r.refreshDue(ctx)

	again, err := db.GetBotAuthDirectory(ctx, "chatgpt")
	require.NoError(t, err)
	require.Equal(t, dir.LastFetchAt, again.LastFetchAt, "not due yet: not fetched")
}
