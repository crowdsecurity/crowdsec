package clibot

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func TestAuthAdd(t *testing.T) {
	ctx := t.Context()

	chatgpt, err := os.ReadFile("../../../pkg/appsec/webbotauth/testdata/chatgpt.json")
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.HandleFunc(webbotauth.WellKnownPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", webbotauth.DirectoryMediaType)
		_, _ = w.Write(chatgpt)
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	db, err := database.NewClient(ctx, &csconfig.DatabaseCfg{Type: "sqlite", DbPath: filepath.Join(t.TempDir(), "cs.db")}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	var out bytes.Buffer

	// require-signed with an unsigned directory: refused, nothing stored.
	err = authAdd(ctx, db, srv.Client(), database.BotAuthDirectoryInput{Name: "signed", RequireSignedDirectory: true}, srv.URL+webbotauth.WellKnownPath, &out)
	require.ErrorContains(t, err, "directory signature")

	err = authAdd(ctx, db, srv.Client(), database.BotAuthDirectoryInput{Name: "chatgpt", Labels: []string{"ai-agent"}}, srv.URL+webbotauth.WellKnownPath, &out)
	require.NoError(t, err)

	entry, err := db.GetBotAuthDirectory(ctx, "chatgpt")
	require.NoError(t, err)
	require.NotEmpty(t, entry.Edges.Keys)
}

func TestWriteCSV(t *testing.T) {
	name, url := "chatgpt", "https://chatgpt.com/.well-known/http-message-signatures-directory"
	last := strfmt.DateTime(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))

	var out bytes.Buffer
	require.NoError(t, writeCSV(&out, models.BotAuthDirectories{{
		Name: &name, URL: &url, Labels: []string{"ai-agent", "openai"}, LastSuccessAt: &last,
		Keys: []*models.BotAuthKey{{}, {}},
	}}))

	// Scripts parse this: the columns are part of the interface.
	require.Equal(t, "name,url,labels,keys,last_success,last_error\n"+
		`chatgpt,https://chatgpt.com/.well-known/http-message-signatures-directory,"ai-agent,openai",2,2026-12-17T10:00:00Z,`+"\n", out.String())
}
