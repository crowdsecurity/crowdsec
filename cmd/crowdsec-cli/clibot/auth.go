package clibot

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/go-openapi/strfmt"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"

	"github.com/crowdsecurity/go-cs-lib/cstime"
	"github.com/crowdsecurity/go-cs-lib/ptr"

	"github.com/crowdsecurity/crowdsec/cmd/crowdsec-cli/core/args"
	"github.com/crowdsecurity/crowdsec/cmd/crowdsec-cli/core/csformat"
	"github.com/crowdsecurity/crowdsec/cmd/crowdsec-cli/core/cstable"
	"github.com/crowdsecurity/crowdsec/cmd/crowdsec-cli/core/require"
	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func (cli *cliBot) newAuthCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               "auth <action>",
		Short:             "Manage the Web Bot Auth key directories the WAF verifies signed bots against",
		Args:              args.NoArgs,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Usage()
		},
	}

	cmd.AddCommand(cli.newAuthAddCmd())
	cmd.AddCommand(cli.newAuthRemoveCmd())
	cmd.AddCommand(cli.newAuthRefreshCmd())
	cmd.AddCommand(cli.newAuthListCmd())
	cmd.AddCommand(cli.newAuthInspectCmd())

	return cmd
}

func (cli *cliBot) db(ctx context.Context) (*database.Client, error) {
	cfg := cli.cfg()

	if err := require.LAPI(cfg); err != nil {
		return nil, err
	}

	return require.DBClient(ctx, cfg.DbConfig)
}

func (cli *cliBot) newAuthAddCmd() *cobra.Command {
	var (
		labels        []string
		description   string
		expiration    cstime.DurationWithDays
		requireSigned bool
	)

	cmd := &cobra.Command{
		Use:   "add <name> <directory-url>",
		Short: "Register a key directory: fetch and validate it, then store it with its keys",
		Example: `cscli bot auth add chatgpt https://chatgpt.com/.well-known/http-message-signatures-directory --label ai-agent
cscli bot auth add google-agent https://agent.bot.goog/.well-known/http-message-signatures-directory -e 30d`,
		Args: args.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := cli.db(cmd.Context())
			if err != nil {
				return err
			}

			in := database.BotAuthDirectoryInput{
				Name:                   args[0],
				Labels:                 labels,
				Description:            description,
				RequireSignedDirectory: requireSigned,
			}

			if expiration != 0 {
				exp := time.Now().Add(time.Duration(expiration))
				in.ExpiresAt = &exp
			}

			return authAdd(cmd.Context(), db, http.DefaultClient, in, args[1], os.Stdout)
		},
	}

	flags := cmd.Flags()
	flags.StringSliceVarP(&labels, "label", "l", nil, "label rules can match on (repeatable)")
	flags.StringVarP(&description, "description", "d", "", "free-text description")
	flags.VarP(&expiration, "expiration", "e", "remove the entry after this duration (e.g. 30d)")
	flags.BoolVar(&requireSigned, "require-signed-directory", false, "only keep keys covered by a valid directory signature")

	return cmd
}

// The directory is fetched from the cscli host so that errors show up right away.
func authAdd(ctx context.Context, db *database.Client, client *http.Client, in database.BotAuthDirectoryInput, rawURL string, out io.Writer) error {
	dirURL, err := webbotauth.NormalizeURL(rawURL)
	if err != nil {
		return err
	}

	if len(dirURL) > 255 {
		return fmt.Errorf("directory URL is longer than 255 characters: %s", dirURL)
	}

	in.URL = dirURL
	now := time.Now()

	dir, err := webbotauth.Fetch(ctx, client, dirURL, "", now)
	if err != nil {
		return err
	}

	if in.RequireSignedDirectory && len(dir.Signed) == 0 {
		return errors.New("no key carries a valid directory signature: add the entry without --require-signed-directory, or ask the bot to sign its directory")
	}

	if err := db.CreateBotAuthDirectory(ctx, in, dir, now); err != nil {
		return err
	}

	fmt.Fprintf(out, "bot auth entry '%s' added with %d key(s)\n", in.Name, len(dir.Keys))

	for _, w := range dir.Warnings {
		fmt.Fprintf(out, "warning: %s\n", w)
	}

	return nil
}

func (cli *cliBot) newAuthRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove a key directory and its keys",
		Args:  args.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := cli.db(cmd.Context())
			if err != nil {
				return err
			}

			if err := db.DeleteBotAuthDirectory(cmd.Context(), args[0]); err != nil {
				return err
			}

			fmt.Fprintf(os.Stdout, "bot auth entry '%s' removed\n", args[0])

			return nil
		},
	}
}

func (cli *cliBot) newAuthRefreshCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "refresh <name>",
		Short: "Fetch a key directory now instead of waiting for its scheduled refresh",
		Args:  args.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := cli.db(cmd.Context())
			if err != nil {
				return err
			}

			return authRefresh(cmd.Context(), db, http.DefaultClient, args[0], os.Stdout)
		},
	}
}

func authRefresh(ctx context.Context, db *database.Client, client *http.Client, name string, out io.Writer) error {
	entry, err := db.GetBotAuthDirectory(ctx, name)
	if err != nil {
		return err
	}

	now := time.Now()

	// No ETag: an explicit refresh always gets the full directory.
	dir, fetchErr := webbotauth.Fetch(ctx, client, entry.URL, "", now)

	if err := db.SaveFetchResult(ctx, entry.ID, dir, fetchErr, now); err != nil {
		return err
	}

	if fetchErr != nil {
		return fmt.Errorf("refreshing '%s' failed, its keys are kept: %w", name, fetchErr)
	}

	fmt.Fprintf(out, "bot auth entry '%s' refreshed: %d key(s)\n", name, len(dir.Keys))

	return nil
}

func (cli *cliBot) apiClient() (*apiclient.ApiClient, error) {
	cfg := cli.cfg()
	if err := cfg.LoadAPIClient(); err != nil {
		return nil, fmt.Errorf("loading api client: %w", err)
	}

	apiURL, err := url.Parse(cfg.API.Client.Credentials.URL)
	if err != nil {
		return nil, fmt.Errorf("parsing api url: %w", err)
	}

	return apiclient.NewClient(&apiclient.Config{
		MachineID:     cfg.API.Client.Credentials.Login,
		Password:      strfmt.Password(cfg.API.Client.Credentials.Password),
		URL:           apiURL,
		VersionPrefix: "v1",
	}), nil
}

func (cli *cliBot) newAuthListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List key directories with their key count and fetch status",
		Args:  args.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := cli.apiClient()
			if err != nil {
				return err
			}

			res, _, err := client.BotAuth.List(cmd.Context(), apiclient.BotAuthListOpts{}, "")
			if err != nil {
				return err
			}

			return cli.renderList(color.Output, res.Directories)
		},
	}
}

func (cli *cliBot) newAuthInspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <name>",
		Short: "Show one key directory with its keys",
		Args:  args.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := cli.apiClient()
			if err != nil {
				return err
			}

			res, _, err := client.BotAuth.List(cmd.Context(), apiclient.BotAuthListOpts{}, "")
			if err != nil {
				return err
			}

			dir := findDirectory(res.Directories, args[0])
			if dir == nil {
				return fmt.Errorf("bot auth directory '%s': %w", args[0], database.ItemNotFound)
			}

			switch cli.cfg().Cscli.Output {
			case "json":
				return writeJSON(color.Output, dir)
			case "raw":
				return writeCSV(color.Output, models.BotAuthDirectories{dir})
			default:
				return cli.inspectHuman(color.Output, dir)
			}
		},
	}
}

func findDirectory(dirs models.BotAuthDirectories, name string) *models.BotAuthDirectory {
	for _, d := range dirs {
		if ptr.OrEmpty(d.Name) == name {
			return d
		}
	}

	return nil
}

func (cli *cliBot) renderList(out io.Writer, dirs models.BotAuthDirectories) error {
	switch cli.cfg().Cscli.Output {
	case "json":
		return writeJSON(out, dirs)
	case "raw":
		return writeCSV(out, dirs)
	}

	t := cstable.NewLight(out, cli.cfg().Cscli.Color).Writer
	t.AppendHeader(table.Row{"Name", "URL", "Labels", "Keys", "Last success", "Last error"})

	for _, d := range dirs {
		t.AppendRow(table.Row{ptr.OrEmpty(d.Name), ptr.OrEmpty(d.URL), strings.Join(d.Labels, ","), len(d.Keys), when(d.LastSuccessAt), d.LastError})
	}

	fmt.Fprintln(out, t.Render())

	return nil
}

func (cli *cliBot) inspectHuman(out io.Writer, d *models.BotAuthDirectory) error {
	info := cstable.NewLight(out, cli.cfg().Cscli.Color).Writer
	info.SetTitle("Bot auth entry: " + ptr.OrEmpty(d.Name))
	info.AppendRows([]table.Row{
		{"URL", ptr.OrEmpty(d.URL)},
		{"Labels", strings.Join(d.Labels, ", ")},
		{"Description", d.Description},
		{"Origin", d.Origin},
		{"Require signed directory", boolp(d.RequireSignedDirectory)},
		{"Expires", when(d.ExpiresAt)},
		{"Last fetch", when(d.LastFetchAt)},
		{"Last success", when(d.LastSuccessAt)},
		{"Last error", d.LastError},
		{"Next refresh", when(d.NextRefreshAt)},
	})
	fmt.Fprintln(out, info.Render())

	for _, w := range d.Warnings {
		fmt.Fprintf(out, "warning: %s\n", w)
	}

	keys := cstable.NewLight(out, cli.cfg().Cscli.Color).Writer
	keys.AppendHeader(table.Row{"Thumbprint", "Kid", "Type", "Not before", "Expires", "Signed directory", "Supported"})

	for _, k := range d.Keys {
		kind := jwkMember(k, "kty")
		if crv := jwkMember(k, "crv"); crv != "" {
			kind += "/" + crv
		}

		keys.AppendRow(table.Row{ptr.OrEmpty(k.Thumbprint), jwkMember(k, "kid"), kind, unix(k.Nbf), unix(k.Exp), boolp(k.DirectorySigned), boolp(k.Supported)})
	}

	fmt.Fprintln(out, keys.Render())

	return nil
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")

	return enc.Encode(v)
}

// -o raw: one row per entry; append new columns at the end.
func writeCSV(out io.Writer, dirs models.BotAuthDirectories) error {
	w := csv.NewWriter(out)

	if err := w.Write([]string{"name", "url", "labels", "keys", "last_success", "last_error"}); err != nil {
		return err
	}

	for _, d := range dirs {
		last := ""
		if d.LastSuccessAt != nil {
			last = time.Time(*d.LastSuccessAt).UTC().Format(time.RFC3339)
		}

		if err := w.Write([]string{ptr.OrEmpty(d.Name), ptr.OrEmpty(d.URL), strings.Join(d.Labels, ","), strconv.Itoa(len(d.Keys)), last, d.LastError}); err != nil {
			return err
		}
	}

	w.Flush()

	return w.Error()
}

func jwkMember(k *models.BotAuthKey, name string) string {
	m, _ := k.Jwk.(map[string]any)
	v, _ := m[name].(string)

	return v
}

func boolp(b *bool) string {
	if b != nil && *b {
		return "yes"
	}

	return "no"
}

func when(t *strfmt.DateTime) string {
	if t == nil {
		return "-"
	}

	return csformat.LocalTime(time.Time(*t)).Format(strfmt.RFC3339Millis)
}

// unix shows a JWK nbf/exp as published: a value in milliseconds stays visibly wrong.
func unix(v *int64) string {
	if v == nil {
		return "-"
	}

	return strconv.FormatInt(*v, 10) + " (" + time.Unix(*v, 0).UTC().Format(time.RFC3339) + ")"
}
