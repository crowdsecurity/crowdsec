package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/golang-jwt/jwt/v4"
	"github.com/jarcoal/httpmock"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"

	"github.com/crowdsecurity/go-cs-lib/cstest"
	"github.com/crowdsecurity/go-cs-lib/version"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/decision"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/machine"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/modelscapi"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

func getDBClient(t *testing.T, ctx context.Context) *database.Client {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "test.sqlite")

	dbClient, err := database.NewClient(ctx, &csconfig.DatabaseCfg{
		Type:   "sqlite",
		DbName: "crowdsec",
		DbPath: dbPath,
	}, nil)
	require.NoError(t, err)

	t.Cleanup(func() {
		if err := dbClient.Ent.Close(); err != nil {
			t.Logf("cleanup: closing db: %v", err)
		}
	})

	return dbClient
}

func getAPIC(t *testing.T, ctx context.Context) *apic {
	t.Helper()
	dbClient := getDBClient(t, ctx)

	return &apic{
		AlertsAddChan: make(chan []*models.Alert),
		// DecisionDeleteChan: make(chan []*models.Decision),
		dbClient:    dbClient,
		mu:          sync.Mutex{},
		startup:     true,
		pullTomb:    tomb.Tomb{},
		pushTomb:    tomb.Tomb{},
		metricsTomb: tomb.Tomb{},
		consoleConfig: &csconfig.ConsoleConfig{
			ShareManualDecisions:  new(false),
			ShareTaintedScenarios: new(false),
			ShareCustomScenarios:  new(false),
			ShareContext:          new(false),
		},
		isPulling:              make(chan bool, 1),
		usageMetricsBatchBytes: usageMetricsBatchBytes,
		shareSignals:           true,
		pullBlocklists:         true,
		pullCommunity:          true,
	}
}

func absDiff(a int, b int) int {
	c := a - b
	if c < 0 {
		return -1 * c
	}

	return c
}

// safeBuffer collects log output written by a background goroutine while the test reads it.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

func assertTotalDecisionCount(t *testing.T, ctx context.Context, dbClient *database.Client, count int) {
	d := dbClient.Ent.Decision.Query().AllX(ctx)
	assert.Len(t, d, count)
}

func assertTotalValidDecisionCount(t *testing.T, dbClient *database.Client, count int) {
	ctx := t.Context()
	d := dbClient.Ent.Decision.Query().Where(
		decision.UntilGT(time.Now()),
	).AllX(ctx)
	assert.Len(t, d, count)
}

func jsonMarshalX(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}

	return data
}

func assertTotalAlertCount(t *testing.T, dbClient *database.Client, count int) {
	ctx := t.Context()
	d := dbClient.Ent.Alert.Query().AllX(ctx)
	assert.Len(t, d, count)
}

func TestAPICCAPIPullIsOld(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)

	isOld, err := api.CAPIPullIsOld(ctx)
	require.NoError(t, err)
	assert.True(t, isOld)

	decision := api.dbClient.Ent.Decision.Create().
		SetUntil(time.Now().Add(time.Hour)).
		SetScenario("crowdsec/test").
		SetType("IP").
		SetScope("Country").
		SetValue("Blah").
		SetOrigin(types.CAPIOrigin).
		SaveX(ctx)

	api.dbClient.Ent.Alert.Create().
		SetCreatedAt(time.Now()).
		SetScenario("crowdsec/test").
		AddDecisions(
			decision,
		).
		SaveX(ctx)

	isOld, err = api.CAPIPullIsOld(ctx)
	require.NoError(t, err)

	assert.False(t, isOld)
}

func TestAPICFetchScenariosListFromDB(t *testing.T) {
	ctx := t.Context()

	tests := []struct {
		name                    string
		machineIDsWithScenarios map[string]string
		expectedScenarios       []string
	}{
		{
			name: "Simple one machine with two scenarios",
			machineIDsWithScenarios: map[string]string{
				"a": "crowdsecurity/http-bf,crowdsecurity/ssh-bf",
			},
			expectedScenarios: []string{"crowdsecurity/ssh-bf", "crowdsecurity/http-bf"},
		},
		{
			name: "Multi machine with custom+hub scenarios",
			machineIDsWithScenarios: map[string]string{
				"a": "crowdsecurity/http-bf,crowdsecurity/ssh-bf,my_scenario",
				"b": "crowdsecurity/http-bf,crowdsecurity/ssh-bf,foo_scenario",
			},
			expectedScenarios: []string{"crowdsecurity/ssh-bf", "crowdsecurity/http-bf", "my_scenario", "foo_scenario"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := getAPIC(t, ctx)
			for machineID, scenarios := range tc.machineIDsWithScenarios {
				api.dbClient.Ent.Machine.Create().
					SetMachineId(machineID).
					SetPassword(testPassword.String()).
					SetIpAddress("1.2.3.4").
					SetScenarios(scenarios).
					ExecX(ctx)
			}

			scenarios, err := api.FetchScenariosListFromDB(ctx)
			require.NoError(t, err)

			for machineID := range tc.machineIDsWithScenarios {
				api.dbClient.Ent.Machine.Delete().Where(machine.MachineIdEQ(machineID)).ExecX(ctx)
			}

			assert.ElementsMatch(t, tc.expectedScenarios, scenarios)
		})
	}
}

func TestNewAPIC(t *testing.T) {
	ctx := t.Context()

	var testConfig *csconfig.OnlineApiClientCfg

	setConfig := func() {
		testConfig = &csconfig.OnlineApiClientCfg{
			Credentials: &csconfig.ApiCredentialsCfg{
				URL:      "http://foobar/",
				Login:    "foo",
				Password: "bar",
			},
			Sharing: new(true),
			PullConfig: csconfig.CapiPullConfig{
				Community:  new(true),
				Blocklists: new(true),
			},
		}
	}

	type args struct {
		dbClient      *database.Client
		consoleConfig *csconfig.ConsoleConfig
	}

	tests := []struct {
		name        string
		args        args
		expectedErr string
		action      func()
	}{
		{
			name:   "simple",
			action: func() {},
			args: args{
				dbClient:      getDBClient(t, ctx),
				consoleConfig: LoadTestConfig(t).API.Server.ConsoleConfig,
			},
		},
		{
			name:   "error in parsing URL",
			action: func() { testConfig.Credentials.URL = "foobar http://" },
			args: args{
				dbClient:      getDBClient(t, ctx),
				consoleConfig: LoadTestConfig(t).API.Server.ConsoleConfig,
			},
			expectedErr: "first path segment in URL cannot contain colon",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setConfig()
			httpmock.Activate()

			defer httpmock.DeactivateAndReset()
			httpmock.RegisterResponder("POST", "http://foobar/v3/watchers/login", httpmock.NewBytesResponder(
				200, jsonMarshalX(
					models.WatcherAuthResponse{
						Code:   200,
						Expire: "2023-01-12T22:51:43Z",
						Token:  "MyToken",
					},
				),
			))
			tc.action()
			_, err := NewAPIC(ctx, testConfig, tc.args.dbClient, tc.args.consoleConfig, nil)
			cstest.RequireErrorContains(t, err, tc.expectedErr)
		})
	}
}

func TestNewServerCAPILogin(t *testing.T) {
	const loginURL = "http://foobar/v3/watchers/login"

	tests := []struct {
		name        string
		responder   httpmock.Responder
		expectedErr string
	}{
		{
			name:      "no answer",
			responder: httpmock.NewErrorResponder(errors.New("no route to host")),
		},
		{
			name:      "server error",
			responder: httpmock.NewStringResponder(http.StatusBadGateway, ""),
		},
		{
			name:        "refused credentials",
			responder:   httpmock.NewStringResponder(http.StatusForbidden, ""),
			expectedErr: "authenticate watcher (foo): API error: http code 403",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			httpmock.Activate()
			defer httpmock.DeactivateAndReset()

			httpmock.RegisterResponder("POST", loginURL, tc.responder)

			config := LoadTestConfig(t).API.Server
			config.OnlineClient = &csconfig.OnlineApiClientCfg{
				Credentials: &csconfig.ApiCredentialsCfg{URL: "http://foobar/", Login: "foo", Password: "bar"},
				Sharing:     new(true),
				PullConfig:  csconfig.CapiPullConfig{Community: new(true), Blocklists: new(true)},
			}

			server, err := NewServer(ctx, config, nil)
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			if tc.expectedErr != "" {
				return
			}

			// CAPI is back: the next request must log in by itself
			token := testJWT(t, jwt.MapClaims{})

			httpmock.RegisterResponder("POST", loginURL, httpmock.NewBytesResponder(
				http.StatusOK, jsonMarshalX(models.WatcherAuthResponse{
					Code:   http.StatusOK,
					Expire: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
					Token:  token,
				}),
			))

			var authorization string

			httpmock.RegisterResponder("GET", "http://foobar/v3/decisions/stream", func(req *http.Request) (*http.Response, error) {
				authorization = req.Header.Get("Authorization")
				return httpmock.NewStringResponse(http.StatusOK, "{}"), nil
			})

			_, _, err = server.apic.apiClient.Decisions.GetStreamV3(ctx, apiclient.DecisionsStreamOpts{})
			require.NoError(t, err)
			require.Equal(t, "Bearer "+token, authorization)
		})
	}
}

func TestAPICGetMetrics(t *testing.T) {
	ctx := t.Context()

	cleanUp := func(api *apic) {
		api.dbClient.Ent.Bouncer.Delete().ExecX(ctx)
		api.dbClient.Ent.Machine.Delete().ExecX(ctx)
	}
	tests := []struct {
		name           string
		machineIDs     []string
		bouncers       []string
		expectedMetric *models.Metrics
	}{
		{
			name:       "no bouncers nor machines should still have bouncers/machines keys in output",
			machineIDs: []string{},
			bouncers:   []string{},
			expectedMetric: &models.Metrics{
				ApilVersion: new(version.String()),
				Bouncers:    []*models.MetricsBouncerInfo{},
				Machines:    []*models.MetricsAgentInfo{},
			},
		},
		{
			name:       "simple",
			machineIDs: []string{"a", "b", "c"},
			bouncers:   []string{"1", "2", "3"},
			expectedMetric: &models.Metrics{
				ApilVersion: new(version.String()),
				Bouncers: []*models.MetricsBouncerInfo{
					{
						CustomName: "1",
						LastPull:   time.Time{}.Format(time.RFC3339),
					}, {
						CustomName: "2",
						LastPull:   time.Time{}.Format(time.RFC3339),
					}, {
						CustomName: "3",
						LastPull:   time.Time{}.Format(time.RFC3339),
					},
				},
				Machines: []*models.MetricsAgentInfo{
					{
						Name:       "a",
						LastPush:   time.Time{}.Format(time.RFC3339),
						LastUpdate: time.Time{}.Format(time.RFC3339),
					},
					{
						Name:       "b",
						LastPush:   time.Time{}.Format(time.RFC3339),
						LastUpdate: time.Time{}.Format(time.RFC3339),
					},
					{
						Name:       "c",
						LastPush:   time.Time{}.Format(time.RFC3339),
						LastUpdate: time.Time{}.Format(time.RFC3339),
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := getAPIC(t, ctx)
			cleanUp(apiClient)

			for i, machineID := range tc.machineIDs {
				apiClient.dbClient.Ent.Machine.Create().
					SetMachineId(machineID).
					SetPassword(testPassword.String()).
					SetIpAddress(fmt.Sprintf("1.2.3.%d", i)).
					SetScenarios("crowdsecurity/test").
					SetLastPush(time.Time{}).
					SetUpdatedAt(time.Time{}).
					ExecX(ctx)
			}

			for i, bouncerName := range tc.bouncers {
				apiClient.dbClient.Ent.Bouncer.Create().
					SetIPAddress(fmt.Sprintf("1.2.3.%d", i)).
					SetName(bouncerName).
					SetAPIKey("foobar").
					SetRevoked(false).
					SetLastPull(time.Time{}).
					ExecX(ctx)
			}

			foundMetrics, err := apiClient.GetMetrics(ctx)
			require.NoError(t, err)

			assert.Equal(t, tc.expectedMetric.Bouncers, foundMetrics.Bouncers)
			assert.Equal(t, tc.expectedMetric.Machines, foundMetrics.Machines)
		})
	}
}

func TestFillAlertsWithDecisions(t *testing.T) {
	httpBfDecisionCommunity := &models.Decision{
		Origin:   new(types.CAPIOrigin),
		Scenario: new("crowdsecurity/http-bf"),
		Scope:    new("ip"),
	}

	sshBfDecisionCommunity := &models.Decision{
		Origin:   new(types.CAPIOrigin),
		Scenario: new("crowdsecurity/ssh-bf"),
		Scope:    new("ip"),
	}

	httpBfDecisionList := &models.Decision{
		Origin:   new(types.ListOrigin),
		Scenario: new("crowdsecurity/http-bf"),
		Scope:    new("ip"),
	}

	sshBfDecisionList := &models.Decision{
		Origin:   new(types.ListOrigin),
		Scenario: new("crowdsecurity/ssh-bf"),
		Scope:    new("ip"),
	}

	type args struct {
		alerts    []*models.Alert
		decisions []*models.Decision
	}

	tests := []struct {
		name string
		args args
		want []*models.Alert
	}{
		{
			name: "1 CAPI alert should pair up with n CAPI decisions",
			args: args{
				alerts:    []*models.Alert{createAlertForDecision(httpBfDecisionCommunity, types.CAPIAlertKind)},
				decisions: []*models.Decision{httpBfDecisionCommunity, sshBfDecisionCommunity, sshBfDecisionCommunity, httpBfDecisionCommunity},
			},
			want: []*models.Alert{
				func() *models.Alert {
					a := createAlertForDecision(httpBfDecisionCommunity, types.CAPIAlertKind)
					a.Decisions = []*models.Decision{httpBfDecisionCommunity, sshBfDecisionCommunity, sshBfDecisionCommunity, httpBfDecisionCommunity}
					return a
				}(),
			},
		},
		{
			name: "List alert should pair up only with decisions having same scenario",
			args: args{
				alerts:    []*models.Alert{createAlertForDecision(httpBfDecisionList, types.CAPIAlertKind), createAlertForDecision(sshBfDecisionList, types.CAPIAlertKind)},
				decisions: []*models.Decision{httpBfDecisionList, httpBfDecisionList, sshBfDecisionList, sshBfDecisionList},
			},
			want: []*models.Alert{
				func() *models.Alert {
					a := createAlertForDecision(httpBfDecisionList, types.CAPIAlertKind)
					a.Decisions = []*models.Decision{httpBfDecisionList, httpBfDecisionList}
					return a
				}(),
				func() *models.Alert {
					a := createAlertForDecision(sshBfDecisionList, types.CAPIAlertKind)
					a.Decisions = []*models.Decision{sshBfDecisionList, sshBfDecisionList}
					return a
				}(),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addCounters, _ := makeAddAndDeleteCounters()
			if got := fillAlertsWithDecisions(tc.args.alerts, tc.args.decisions, addCounters); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("fillAlertsWithDecisions() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAPICWhitelists(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)
	// one whitelist on IP, one on CIDR
	api.whitelists = &csconfig.CapiWhitelist{}
	api.whitelists.Ips = append(api.whitelists.Ips, netip.MustParseAddr("9.2.3.4"), netip.MustParseAddr("7.2.3.4"))

	tnet, err := netip.ParsePrefix("13.2.3.0/24")
	require.NoError(t, err)

	api.whitelists.Cidrs = append(api.whitelists.Cidrs, tnet)

	tnet, err = netip.ParsePrefix("11.2.3.0/24")
	require.NoError(t, err)

	api.whitelists.Cidrs = append(api.whitelists.Cidrs, tnet)

	api.dbClient.Ent.Decision.Create().
		SetOrigin(types.CAPIOrigin).
		SetType("ban").
		SetValue("9.9.9.9").
		SetScope("Ip").
		SetScenario("crowdsecurity/ssh-bf").
		SetUntil(time.Now().Add(time.Hour)).
		ExecX(ctx)
	assertTotalDecisionCount(t, ctx, api.dbClient, 1)
	assertTotalValidDecisionCount(t, api.dbClient, 1)
	httpmock.Activate()

	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/api/decisions/stream", httpmock.NewBytesResponder(
		200, jsonMarshalX(
			modelscapi.GetDecisionsStreamResponse{
				Deleted: modelscapi.GetDecisionsStreamResponseDeleted{
					&modelscapi.GetDecisionsStreamResponseDeletedItem{
						Decisions: []string{
							"9.9.9.9", // This is already present in DB
							"9.1.9.9", // This is not present in DB
						},
						Scope: new("Ip"),
					}, // This is already present in DB
				},
				New: modelscapi.GetDecisionsStreamResponseNew{
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("13.2.3.4"), // wl by cidr
								Duration: new("24h"),
							},
						},
					},

					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("2.2.3.4"),
								Duration: new("24h"),
							},
						},
					},
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test2"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("13.2.3.5"), // wl by cidr
								Duration: new("24h"),
							},
						},
					}, // These two are from community list.
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("6.2.3.4"),
								Duration: new("24h"),
							},
						},
					},
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("9.2.3.4"), // wl by ip
								Duration: new("24h"),
							},
						},
					},
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("10.2.3.4"), // wl by allowlist that we pull at the same time
								Duration: new("24h"),
							},
						},
					},
				},
				Links: &modelscapi.GetDecisionsStreamResponseLinks{
					Blocklists: []*modelscapi.BlocklistLink{
						{
							URL:         new("http://api.crowdsec.net/blocklist1"),
							Name:        new("blocklist1"),
							Scope:       new("Ip"),
							Remediation: new("ban"),
							Duration:    new("24h"),
						},
						{
							URL:         new("http://api.crowdsec.net/blocklist2"),
							Name:        new("blocklist2"),
							Scope:       new("Ip"),
							Remediation: new("ban"),
							Duration:    new("24h"),
						},
					},
					Allowlists: []*modelscapi.AllowlistLink{
						{
							URL:         new("http://api.crowdsec.net/allowlist1"),
							Name:        new("allowlist1"),
							ID:          new("1"),
							Description: new("test"),
							CreatedAt:   new(strfmt.DateTime(time.Now())),
						},
					},
				},
			},
		),
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist1", httpmock.NewStringResponder(
		200, "1.2.3.6",
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist2", httpmock.NewStringResponder(
		200, "1.2.3.7",
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/allowlist1", httpmock.NewStringResponder(
		200, `{"value":"10.2.3.4"}`,
	))

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	apic, err := apiclient.NewDefaultClient(
		url,
		"/api",
		"",
		nil,
	)
	require.NoError(t, err)

	api.apiClient = apic
	err = api.PullTop(ctx, false)
	require.NoError(t, err)

	allowlists, err := api.dbClient.ListAllowLists(ctx, true)
	require.NoError(t, err)

	require.Len(t, allowlists, 1)
	require.Equal(t, "allowlist1", allowlists[0].Name)
	require.Equal(t, "test", allowlists[0].Description)
	require.True(t, allowlists[0].FromConsole)

	assertTotalDecisionCount(t, ctx, api.dbClient, 5) // 2 from FIRE + 2 from bl + 1 existing
	assertTotalValidDecisionCount(t, api.dbClient, 4)
	assertTotalAlertCount(t, api.dbClient, 3) // 2 for list sub , 1 for community list.
	alerts := api.dbClient.Ent.Alert.Query().AllX(ctx)
	validDecisions := api.dbClient.Ent.Decision.Query().Where(
		decision.UntilGT(time.Now())).
		AllX(ctx)

	decisionScenarioFreq := make(map[string]int)
	decisionIP := make(map[string]int)

	alertScenario := make(map[string]int)

	for _, alert := range alerts {
		alertScenario[alert.SourceScope]++
	}

	assert.Equal(t, types.CAPIAlertKind.String(), alerts[0].Kind) // All alerts are from CAPI
	assert.Equal(t, types.CAPIAlertKind.String(), alerts[1].Kind)
	assert.Equal(t, types.CAPIAlertKind.String(), alerts[2].Kind)

	assert.Len(t, alertScenario, 3)
	assert.Equal(t, 1, alertScenario[types.CommunityBlocklistPullSourceScope])
	assert.Equal(t, 1, alertScenario["lists:blocklist1"])
	assert.Equal(t, 1, alertScenario["lists:blocklist2"])

	for _, decisions := range validDecisions {
		decisionScenarioFreq[decisions.Scenario]++
		decisionIP[decisions.Value]++
	}

	assert.Equal(t, 1, decisionIP["2.2.3.4"], 1)
	assert.Equal(t, 1, decisionIP["6.2.3.4"], 1)

	if _, ok := decisionIP["13.2.3.4"]; ok {
		t.Error("13.2.3.4 is whitelisted")
	}

	if _, ok := decisionIP["13.2.3.5"]; ok {
		t.Error("13.2.3.5 is whitelisted")
	}

	if _, ok := decisionIP["9.2.3.4"]; ok {
		t.Error("9.2.3.4 is whitelisted")
	}

	if _, ok := decisionIP["10.2.3.4"]; ok {
		t.Error("10.2.3.4 is whitelisted")
	}

	assert.Equal(t, 1, decisionScenarioFreq["blocklist1"], 1)
	assert.Equal(t, 1, decisionScenarioFreq["blocklist2"], 1)
	assert.Equal(t, 2, decisionScenarioFreq["crowdsecurity/test1"], 2)
}

func TestAPICPullTop(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)
	api.dbClient.Ent.Decision.Create().
		SetOrigin(types.CAPIOrigin).
		SetType("ban").
		SetValue("9.9.9.9").
		SetScope("Ip").
		SetScenario("crowdsecurity/ssh-bf").
		SetUntil(time.Now().Add(time.Hour)).
		ExecX(ctx)
	assertTotalDecisionCount(t, ctx, api.dbClient, 1)
	assertTotalValidDecisionCount(t, api.dbClient, 1)
	httpmock.Activate()

	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/api/decisions/stream", httpmock.NewBytesResponder(
		200, jsonMarshalX(
			modelscapi.GetDecisionsStreamResponse{
				Deleted: modelscapi.GetDecisionsStreamResponseDeleted{
					&modelscapi.GetDecisionsStreamResponseDeletedItem{
						Decisions: []string{
							"9.9.9.9", // This is already present in DB
							"9.1.9.9", // This is not present in DB
						},
						Scope: new("Ip"),
					}, // This is already present in DB
				},
				New: modelscapi.GetDecisionsStreamResponseNew{
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("1.2.3.4"),
								Duration: new("24h"),
							},
						},
					},
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test2"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("1.2.3.5"),
								Duration: new("24h"),
							},
						},
					}, // These two are from community list.
				},
				Links: &modelscapi.GetDecisionsStreamResponseLinks{
					Blocklists: []*modelscapi.BlocklistLink{
						{
							URL:         new("http://api.crowdsec.net/blocklist1"),
							Name:        new("blocklist1"),
							Scope:       new("Ip"),
							Remediation: new("ban"),
							Duration:    new("24h"),
						},
						{
							URL:         new("http://api.crowdsec.net/blocklist2"),
							Name:        new("blocklist2"),
							Scope:       new("Ip"),
							Remediation: new("ban"),
							Duration:    new("24h"),
						},
					},
				},
			},
		),
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist1", httpmock.NewStringResponder(
		200, "1.2.3.6",
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist2", httpmock.NewStringResponder(
		200, "1.2.3.7",
	))

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	apic, err := apiclient.NewDefaultClient(
		url,
		"/api",
		"",
		nil,
	)
	require.NoError(t, err)

	api.apiClient = apic
	err = api.PullTop(ctx, false)
	require.NoError(t, err)

	assertTotalDecisionCount(t, ctx, api.dbClient, 5)
	assertTotalValidDecisionCount(t, api.dbClient, 4)
	assertTotalAlertCount(t, api.dbClient, 3) // 2 for list sub , 1 for community list.
	alerts := api.dbClient.Ent.Alert.Query().AllX(ctx)
	validDecisions := api.dbClient.Ent.Decision.Query().Where(
		decision.UntilGT(time.Now())).
		AllX(ctx)

	decisionScenarioFreq := make(map[string]int)
	alertScenario := make(map[string]int)

	for _, alert := range alerts {
		alertScenario[alert.SourceScope]++
	}

	assert.Len(t, alertScenario, 3)
	assert.Equal(t, 1, alertScenario[types.CommunityBlocklistPullSourceScope])
	assert.Equal(t, 1, alertScenario["lists:blocklist1"])
	assert.Equal(t, 1, alertScenario["lists:blocklist2"])

	for _, decisions := range validDecisions {
		decisionScenarioFreq[decisions.Scenario]++
	}

	assert.Equal(t, 1, decisionScenarioFreq["blocklist1"], 1)
	assert.Equal(t, 1, decisionScenarioFreq["blocklist2"], 1)
	assert.Equal(t, 1, decisionScenarioFreq["crowdsecurity/test1"], 1)
	assert.Equal(t, 1, decisionScenarioFreq["crowdsecurity/test2"], 1)
}

func TestAPICPullTopBLCacheFirstCall(t *testing.T) {
	ctx := t.Context()
	// no decision in db, no last modified parameter.
	api := getAPIC(t, ctx)

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/api/decisions/stream", httpmock.NewBytesResponder(
		200, jsonMarshalX(
			modelscapi.GetDecisionsStreamResponse{
				New: modelscapi.GetDecisionsStreamResponseNew{
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("1.2.3.4"),
								Duration: new("24h"),
							},
						},
					},
				},
				Links: &modelscapi.GetDecisionsStreamResponseLinks{
					Blocklists: []*modelscapi.BlocklistLink{
						{
							URL:         new("http://api.crowdsec.net/blocklist1"),
							Name:        new("blocklist1"),
							Scope:       new("Ip"),
							Remediation: new("ban"),
							Duration:    new("24h"),
						},
					},
				},
			},
		),
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist1", func(req *http.Request) (*http.Response, error) {
		assert.Empty(t, req.Header.Get("If-Modified-Since"))
		return httpmock.NewStringResponse(200, "1.2.3.4"), nil
	})

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	apic, err := apiclient.NewDefaultClient(
		url,
		"/api",
		"",
		nil,
	)
	require.NoError(t, err)

	api.apiClient = apic
	err = api.PullTop(ctx, false)
	require.NoError(t, err)

	blocklistConfigItemName := "blocklist:blocklist1:last_pull"
	lastPullTimestamp, err := api.dbClient.GetConfigItem(ctx, blocklistConfigItemName)
	require.NoError(t, err)
	assert.NotEmpty(t, lastPullTimestamp)

	// new call should return 304 and should not change lastPullTimestamp
	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist1", func(req *http.Request) (*http.Response, error) {
		assert.NotEmpty(t, req.Header.Get("If-Modified-Since"))
		return httpmock.NewStringResponse(304, ""), nil
	})

	err = api.PullTop(ctx, false)
	require.NoError(t, err)
	secondLastPullTimestamp, err := api.dbClient.GetConfigItem(ctx, blocklistConfigItemName)
	require.NoError(t, err)
	assert.Equal(t, lastPullTimestamp, secondLastPullTimestamp)
}

func TestAPICPullTopBLCacheForceCall(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	// create a decision about to expire. It should force fetch
	alertInstance := api.dbClient.Ent.Alert.
		Create().
		SetScenario("update list").
		SetSourceScope("list:blocklist1").
		SetSourceValue("list:blocklist1").
		SaveX(ctx)

	api.dbClient.Ent.Decision.Create().
		SetOrigin(types.ListOrigin).
		SetType("ban").
		SetValue("9.9.9.9").
		SetScope("Ip").
		SetScenario("blocklist1").
		SetUntil(time.Now().Add(time.Hour)).
		SetOwnerID(alertInstance.ID).
		ExecX(ctx)

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/api/decisions/stream", httpmock.NewBytesResponder(
		200, jsonMarshalX(
			modelscapi.GetDecisionsStreamResponse{
				New: modelscapi.GetDecisionsStreamResponseNew{
					&modelscapi.GetDecisionsStreamResponseNewItem{
						Scenario: new("crowdsecurity/test1"),
						Scope:    new("Ip"),
						Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
							{
								Value:    new("1.2.3.4"),
								Duration: new("24h"),
							},
						},
					},
				},
				Links: &modelscapi.GetDecisionsStreamResponseLinks{
					Blocklists: []*modelscapi.BlocklistLink{
						{
							URL:         new("http://api.crowdsec.net/blocklist1"),
							Name:        new("blocklist1"),
							Scope:       new("Ip"),
							Remediation: new("ban"),
							Duration:    new("24h"),
						},
					},
				},
			},
		),
	))

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist1", func(req *http.Request) (*http.Response, error) {
		assert.Empty(t, req.Header.Get("If-Modified-Since"))
		return httpmock.NewStringResponse(304, ""), nil
	})

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	apic, err := apiclient.NewDefaultClient(
		url,
		"/api",
		"",
		nil,
	)
	require.NoError(t, err)

	api.apiClient = apic
	err = api.PullTop(ctx, false)
	require.NoError(t, err)
}

func TestAPICPullBlocklistCall(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	httpmock.RegisterResponder("GET", "http://api.crowdsec.net/blocklist1", func(req *http.Request) (*http.Response, error) {
		assert.Empty(t, req.Header.Get("If-Modified-Since"))
		return httpmock.NewStringResponse(200, "1.2.3.4"), nil
	})

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	apic, err := apiclient.NewDefaultClient(
		url,
		"/api",
		"",
		nil,
	)
	require.NoError(t, err)

	api.apiClient = apic
	err = api.PullBlocklist(ctx, &modelscapi.BlocklistLink{
		URL:         new("http://api.crowdsec.net/blocklist1"),
		Name:        new("blocklist1"),
		Scope:       new("Ip"),
		Remediation: new("ban"),
		Duration:    new("24h"),
	}, true)
	require.NoError(t, err)
}

func TestAPICPush(t *testing.T) {
	ctx := t.Context()
	tests := []struct {
		name          string
		alerts        []*models.Alert
		expectedCalls int
	}{
		{
			name: "simple single alert",
			alerts: []*models.Alert{
				{
					Scenario:        new("crowdsec/test"),
					ScenarioHash:    new("certified"),
					ScenarioVersion: new("v1.0"),
					Simulated:       new(false),
					Source:          &models.Source{},
				},
			},
			expectedCalls: 1,
		},
		{
			name: "simulated alert is not pushed",
			alerts: []*models.Alert{
				{
					Scenario:        new("crowdsec/test"),
					ScenarioHash:    new("certified"),
					ScenarioVersion: new("v1.0"),
					Simulated:       new(true),
					Source:          &models.Source{},
				},
			},
			expectedCalls: 0,
		},
		{
			name:          "1 request per 200 alerts",
			expectedCalls: 2,
			alerts: func() []*models.Alert {
				alerts := make([]*models.Alert, 400)
				for i := range 400 {
					alerts[i] = &models.Alert{
						Scenario:        new("crowdsec/test"),
						ScenarioHash:    new("certified"),
						ScenarioVersion: new("v1.0"),
						Simulated:       new(false),
						Source:          &models.Source{},
					}
				}

				return alerts
			}(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := getAPIC(t, ctx)
			api.pushInterval = time.Millisecond
			api.pushIntervalFirst = time.Millisecond
			url, err := url.ParseRequestURI("http://api.crowdsec.net/")
			require.NoError(t, err)

			httpmock.Activate()
			defer httpmock.DeactivateAndReset()

			apic, err := apiclient.NewDefaultClient(
				url,
				"/api",
				"",
				nil,
			)
			require.NoError(t, err)

			api.apiClient = apic

			httpmock.RegisterResponder("POST", "http://api.crowdsec.net/api/signals", httpmock.NewBytesResponder(200, []byte{}))

			// capture the alerts to avoid datarace
			alerts := tc.alerts
			go func() {
				api.AlertsAddChan <- alerts

				time.Sleep(time.Second)
				api.Shutdown()
			}()

			err = api.Push(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedCalls, httpmock.GetTotalCallCount())
		})
	}
}

func TestAPICPushSlowCAPI(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)
	api.pushInterval = time.Millisecond
	api.pushIntervalFirst = time.Millisecond

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	api.apiClient, err = apiclient.NewDefaultClient(url, "/api", "", nil)
	require.NoError(t, err)

	var inFlight, maxInFlight atomic.Int32

	httpmock.RegisterResponder("POST", "http://api.crowdsec.net/api/signals", func(*http.Request) (*http.Response, error) {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)

		for cur := maxInFlight.Load(); n > cur && !maxInFlight.CompareAndSwap(cur, n); cur = maxInFlight.Load() {
		}

		time.Sleep(100 * time.Millisecond)

		return httpmock.NewBytesResponse(200, []byte{}), nil
	})

	go func() {
		// many ticks happen while each push is still running
		for range 10 {
			api.AlertsAddChan <- []*models.Alert{{
				Scenario:        new("crowdsec/test"),
				ScenarioHash:    new("certified"),
				ScenarioVersion: new("v1.0"),
				Simulated:       new(false),
				Source:          &models.Source{},
			}}

			time.Sleep(50 * time.Millisecond)
		}

		time.Sleep(200 * time.Millisecond)
		api.Shutdown()
	}()

	require.NoError(t, api.Push(ctx))
	require.Greater(t, httpmock.GetTotalCallCount(), 1)
	require.Equal(t, int32(1), maxInFlight.Load())
}

func TestSplitSignals(t *testing.T) {
	signal := func(scenario string) *modelscapi.AddSignalsRequestItem {
		return &modelscapi.AddSignalsRequestItem{Scenario: new(scenario)}
	}

	signalSize := func(s *modelscapi.AddSignalsRequestItem) int {
		raw, err := json.Marshal(s)
		require.NoError(t, err)

		return len(raw)
	}

	small := signal("a")
	big := signal(strings.Repeat("b", 10000))
	// room for exactly 2 small signals: brackets, newline, 2 signals with their separator
	twoSmall := 3 + 2*(signalSize(small)+1)

	tests := []struct {
		name     string
		signals  []*modelscapi.AddSignalsRequestItem
		maxItems int
		maxBytes int
		expected []int
	}{
		{
			name:     "empty",
			maxItems: 2,
			maxBytes: 1024,
			expected: nil,
		},
		{
			name:     "split on count",
			signals:  []*modelscapi.AddSignalsRequestItem{small, small, small, small, small},
			maxItems: 2,
			maxBytes: 1024,
			expected: []int{2, 2, 1},
		},
		{
			name:     "split on size",
			signals:  []*modelscapi.AddSignalsRequestItem{small, small, small, small, small},
			maxItems: 100,
			maxBytes: twoSmall,
			expected: []int{2, 2, 1},
		},
		{
			name:     "one byte short",
			signals:  []*modelscapi.AddSignalsRequestItem{small, small, small},
			maxItems: 100,
			maxBytes: twoSmall - 1,
			expected: []int{1, 1, 1},
		},
		{
			name:     "oversized signal is dropped",
			signals:  []*modelscapi.AddSignalsRequestItem{small, big, small},
			maxItems: 100,
			maxBytes: twoSmall,
			expected: []int{2},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			batches := splitSignals(tc.signals, tc.maxItems, tc.maxBytes)

			var sizes []int

			for _, batch := range batches {
				sizes = append(sizes, len(batch))

				body, err := json.Marshal(batch)
				require.NoError(t, err)
				require.LessOrEqual(t, len(body)+1, tc.maxBytes)
			}

			require.Equal(t, tc.expected, sizes)
		})
	}
}

// testJWT returns an unsigned token: the client only reads its claims.
func testJWT(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()

	raw, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	return raw
}

func TestCurrentPushSchedule(t *testing.T) {
	ctx := t.Context()

	tests := []struct {
		name     string
		claims   jwt.MapClaims
		interval time.Duration
		cooldown time.Duration
	}{
		{"no token", nil, 5 * time.Minute, 0},
		{"not enrolled", jwt.MapClaims{"id": "machine"}, 5 * time.Minute, 0},
		{"not enrolled, stale plan claim", jwt.MapClaims{"id": "machine", "subscription_type": apiclient.SubscriptionTypeCommunity}, 5 * time.Minute, 0},
		{"community", jwt.MapClaims{"organization_id": "org", "subscription_type": apiclient.SubscriptionTypeCommunity}, 10 * time.Second, time.Minute},
		{"enterprise", jwt.MapClaims{"organization_id": "org", "subscription_type": apiclient.SubscriptionTypeEnterprise}, 10 * time.Second, 0},
		{"secops", jwt.MapClaims{"organization_id": "org", "subscription_type": apiclient.SubscriptionTypeSecOps}, 10 * time.Second, 0},
		{"enrolled, no plan", jwt.MapClaims{"organization_id": "org"}, 10 * time.Second, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			url, err := url.ParseRequestURI("http://api.crowdsec.net/")
			require.NoError(t, err)

			api := getAPIC(t, ctx)
			api.apiClient = apiclient.NewClient(&apiclient.Config{URL: url, VersionPrefix: "v3"})

			if tc.claims != nil {
				api.apiClient.GetClient().Transport.(*apiclient.JWTTransport).Token = testJWT(t, tc.claims)
			}

			api.setEnrollment()

			interval, cooldown := api.currentPushSchedule()
			require.Equal(t, tc.interval, interval)
			require.Equal(t, tc.cooldown, cooldown)
		})
	}
}

// A network error drops the token until the next login: the schedule keeps the last known
// state meanwhile, and follows the new token after the login.
func TestPushScheduleAfterTokenReset(t *testing.T) {
	ctx := t.Context()

	notEnrolled := jwt.MapClaims{"id": "machine"}
	community := jwt.MapClaims{"organization_id": "org", "subscription_type": apiclient.SubscriptionTypeCommunity}
	enterprise := jwt.MapClaims{"organization_id": "org", "subscription_type": apiclient.SubscriptionTypeEnterprise}

	tests := []struct {
		name          string
		before        jwt.MapClaims
		after         jwt.MapClaims
		wantBefore    time.Duration
		wantAfter     time.Duration
		cooldownAfter time.Duration
	}{
		{"not enrolled", notEnrolled, notEnrolled, 5 * time.Minute, 5 * time.Minute, 0},
		{"enrolled while running", notEnrolled, community, 5 * time.Minute, 10 * time.Second, time.Minute},
		{"community", community, community, 10 * time.Second, 10 * time.Second, time.Minute},
		{"enterprise", enterprise, enterprise, 10 * time.Second, 10 * time.Second, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			httpmock.Activate()
			defer httpmock.DeactivateAndReset()

			login := func(claims jwt.MapClaims) {
				httpmock.RegisterResponder("POST", "http://foobar/v3/watchers/login", httpmock.NewBytesResponder(
					200, jsonMarshalX(models.WatcherAuthResponse{
						Code:   200,
						Expire: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
						Token:  testJWT(t, claims),
					}),
				))
			}

			httpmock.RegisterResponder("GET", "http://foobar/v3/decisions/stream", httpmock.NewBytesResponder(200, []byte("{}")))
			login(tc.before)

			api, err := NewAPIC(ctx, &csconfig.OnlineApiClientCfg{
				Credentials: &csconfig.ApiCredentialsCfg{URL: "http://foobar/", Login: "foo", Password: "bar"},
				Sharing:     new(true),
				PullConfig:  csconfig.CapiPullConfig{Community: new(true), Blocklists: new(true)},
			}, getDBClient(t, ctx), LoadTestConfig(t).API.Server.ConsoleConfig, nil)
			require.NoError(t, err)

			interval, _ := api.currentPushSchedule()
			require.Equal(t, tc.wantBefore, interval)

			api.apiClient.GetClient().Transport.(*apiclient.JWTTransport).ResetToken()

			interval, _ = api.currentPushSchedule()
			require.Equal(t, tc.wantBefore, interval)

			// the next request logs in again
			login(tc.after)

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://foobar/v3/decisions/stream", http.NoBody)
			require.NoError(t, err)

			resp, err := api.apiClient.GetClient().Do(req)
			require.NoError(t, err)
			resp.Body.Close()

			interval, cooldown := api.currentPushSchedule()
			require.Equal(t, tc.wantAfter, interval)
			require.Equal(t, tc.cooldownAfter, cooldown)
		})
	}
}

func TestAPICPushCooldown(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)
	api.pushInterval = 10 * time.Millisecond
	api.pushIntervalFirst = 10 * time.Millisecond
	api.pushCooldown = 300 * time.Millisecond

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	url, err := url.ParseRequestURI("http://api.crowdsec.net/")
	require.NoError(t, err)

	api.apiClient, err = apiclient.NewDefaultClient(url, "/api", "", nil)
	require.NoError(t, err)

	var (
		mu       sync.Mutex
		requests []time.Time
	)

	httpmock.RegisterResponder("POST", "http://api.crowdsec.net/api/signals", func(*http.Request) (*http.Response, error) {
		mu.Lock()
		requests = append(requests, time.Now())
		mu.Unlock()

		return httpmock.NewBytesResponse(200, []byte{}), nil
	})

	alert := []*models.Alert{{
		Scenario:        new("crowdsec/test"),
		ScenarioHash:    new("certified"),
		ScenarioVersion: new("v1.0"),
		Simulated:       new(false),
		Source:          &models.Source{},
	}}

	var firstAlert time.Time

	go func() {
		// a steady stream, longer than a few cooldowns
		firstAlert = time.Now()
		for range 100 {
			api.AlertsAddChan <- alert

			time.Sleep(10 * time.Millisecond)
		}

		// let the last signals go out on a tick, so that shutdown has nothing left to flush
		time.Sleep(500 * time.Millisecond)
		api.Shutdown()
	}()

	require.NoError(t, api.Push(ctx))

	mu.Lock()
	defer mu.Unlock()

	require.GreaterOrEqual(t, len(requests), 3)
	require.Less(t, requests[0].Sub(firstAlert), 100*time.Millisecond, "the first alert after a quiet period is not delayed")

	for i := 1; i < len(requests); i++ {
		require.GreaterOrEqual(t, requests[i].Sub(requests[i-1]), 250*time.Millisecond, "a steady stream is batched")
	}
}

func TestAPICPull(t *testing.T) {
	ctx := t.Context()
	api := getAPIC(t, ctx)
	tests := []struct {
		name                  string
		setUp                 func()
		expectedDecisionCount int
		logContains           string
	}{
		{
			name:        "test pull if no scenarios are present",
			setUp:       func() {},
			logContains: "scenario list is empty, will not pull yet",
		},
		{
			name: "test pull",
			setUp: func() {
				api.dbClient.Ent.Machine.Create().
					SetMachineId("1.2.3.4").
					SetPassword(testPassword.String()).
					SetIpAddress("1.2.3.4").
					SetScenarios("crowdsecurity/ssh-bf").
					ExecX(ctx)
			},
			expectedDecisionCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api = getAPIC(t, ctx)
			api.pullInterval = time.Millisecond
			api.pullIntervalFirst = time.Millisecond
			url, err := url.ParseRequestURI("http://api.crowdsec.net/")
			require.NoError(t, err)
			httpmock.Activate()

			defer httpmock.DeactivateAndReset()

			apic, err := apiclient.NewDefaultClient(
				url,
				"/api",
				"",
				nil,
			)
			require.NoError(t, err)

			api.apiClient = apic

			httpmock.RegisterNoResponder(httpmock.NewBytesResponder(200, jsonMarshalX(
				modelscapi.GetDecisionsStreamResponse{
					New: modelscapi.GetDecisionsStreamResponseNew{
						&modelscapi.GetDecisionsStreamResponseNewItem{
							Scenario: new("crowdsecurity/ssh-bf"),
							Scope:    new("Ip"),
							Decisions: []*modelscapi.GetDecisionsStreamResponseNewItemDecisionsItems0{
								{
									Value:    new("1.2.3.5"),
									Duration: new("24h"),
								},
							},
						},
					},
				},
			)))
			tc.setUp()

			buf := &safeBuffer{}

			oldOut := logrus.StandardLogger().Out
			logrus.SetOutput(buf)

			t.Cleanup(func() { logrus.SetOutput(oldOut) })

			pullDone := make(chan error, 1)

			go func() {
				pullDone <- api.Pull(ctx)
			}()

			// join the pull routine before the buffer and the db go away, even if an assertion below fails
			t.Cleanup(func() {
				api.Shutdown()

				select {
				case err := <-pullDone:
					assert.NoError(t, err)
				case <-time.After(10 * time.Second):
					t.Error("Pull() did not return after Shutdown()")
				}
			})

			if tc.logContains != "" {
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					assert.Contains(c, buf.String(), tc.logContains)
				}, 10*time.Second, 20*time.Millisecond)
			}

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				decisions, err := api.dbClient.Ent.Decision.Query().All(ctx)
				if !assert.NoError(c, err) {
					return
				}

				assert.Len(c, decisions, tc.expectedDecisionCount)
			}, 10*time.Second, 20*time.Millisecond)
		})
	}
}

func TestShouldShareAlert(t *testing.T) {
	tests := []struct {
		name          string
		consoleConfig *csconfig.ConsoleConfig
		shareSignals  bool
		alert         *models.Alert
		expectedRet   bool
		expectedTrust string
	}{
		{
			name: "custom alert should be shared if config enables it",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareCustomScenarios: new(true),
			},
			alert:         &models.Alert{Simulated: new(false)},
			shareSignals:  true,
			expectedRet:   true,
			expectedTrust: "custom",
		},
		{
			name: "custom alert should not be shared if config disables it",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareCustomScenarios: new(false),
			},
			alert:         &models.Alert{Simulated: new(false)},
			shareSignals:  true,
			expectedRet:   false,
			expectedTrust: "custom",
		},
		{
			name: "manual alert should be shared if config enables it",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareManualDecisions: new(true),
			},
			shareSignals: true,
			alert: &models.Alert{
				Simulated: new(false),
				Decisions: []*models.Decision{{Origin: new(types.CscliOrigin)}},
			},
			expectedRet:   true,
			expectedTrust: "manual",
		},
		{
			name: "manual alert should not be shared if config disables it",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareManualDecisions: new(false),
			},
			shareSignals: true,
			alert: &models.Alert{
				Simulated: new(false),
				Decisions: []*models.Decision{{Origin: new(types.CscliOrigin)}},
			},
			expectedRet:   false,
			expectedTrust: "manual",
		},
		{
			name: "manual alert should be shared if config enables it",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareTaintedScenarios: new(true),
			},
			shareSignals: true,
			alert: &models.Alert{
				Simulated:    new(false),
				ScenarioHash: new("whateverHash"),
			},
			expectedRet:   true,
			expectedTrust: "tainted",
		},
		{
			name: "manual alert should not be shared if config disables it",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareTaintedScenarios: new(false),
			},
			shareSignals: true,
			alert: &models.Alert{
				Simulated:    new(false),
				ScenarioHash: new("whateverHash"),
			},
			expectedRet:   false,
			expectedTrust: "tainted",
		},
		{
			name: "manual alert should not be shared if global sharing is disabled",
			consoleConfig: &csconfig.ConsoleConfig{
				ShareManualDecisions: new(true),
			},
			shareSignals: false,
			alert: &models.Alert{
				Simulated:    new(false),
				ScenarioHash: new("whateverHash"),
			},
			expectedRet:   false,
			expectedTrust: "manual",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ret := shouldShareAlert(tc.alert, tc.consoleConfig, tc.shareSignals)
			assert.Equal(t, tc.expectedRet, ret)
		})
	}
}
