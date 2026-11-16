package appsecacquisition

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/davecgh/go-spew/spew"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/allowlists"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/appsec_rule"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/hookreq"
	"github.com/crowdsecurity/crowdsec/pkg/cwhub"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

type appsecRuleTest struct {
	name                   string
	expected_load_ok       bool
	inband_rules           []appsec_rule.CustomRule
	outofband_rules        []appsec_rule.CustomRule
	inband_native_rules    []string
	outofband_native_rules []string
	// schemas registers OpenAPI schemas (ref → YAML content) on the
	// RequestValidator after Build, so hooks can refer to them via
	// ValidateRequestWithSchema(ref).
	schemas      map[string]string
	on_load      []appsec.Hook
	pre_eval     []appsec.Hook
	post_eval    []appsec.Hook
	on_match     []appsec.Hook
	on_challenge []appsec.Hook
	// Phase-scoped hooks (dispatched only during the matching phase)
	inband_on_match        []appsec.Hook
	inband_pre_eval        []appsec.Hook
	inband_post_eval       []appsec.Hook
	inband_on_challenge    []appsec.Hook
	outofband_on_match     []appsec.Hook
	outofband_pre_eval     []appsec.Hook
	outofband_post_eval    []appsec.Hook
	BouncerBlockedHTTPCode int
	UserBlockedHTTPCode    int
	UserPassedHTTPCode     int
	DefaultRemediation     string
	DefaultPassAction      string
	input_request          appsec.ParsedRequest
	afterload_asserts      func(runner AppsecRunner)
	output_asserts         func(events []pipeline.Event, responses []appsec.AppsecTempResponse, appsecResponse appsec.BodyResponse, statusCode int)
}

func setupLapi() (*http.ServeMux, string, func()) {
	return setupWithPrefix("v1")
}

func setupWithPrefix(urlPrefix string) (*http.ServeMux, string, func()) {
	// mux is the HTTP request multiplexer used with the test server.
	mux := http.NewServeMux()
	baseURLPath := "/" + urlPrefix

	apiHandler := http.NewServeMux()
	apiHandler.Handle(baseURLPath+"/", http.StripPrefix(baseURLPath, mux))

	server := httptest.NewServer(apiHandler)

	return mux, server.URL, server.Close
}

func runTests(t *testing.T, tests []appsecRuleTest) {
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testAppSecEngine(t, test)
		})
	}
}

func testAppSecEngine(t *testing.T, test appsecRuleTest) {
	if testing.Verbose() {
		log.SetLevel(log.TraceLevel)
	} else {
		log.SetLevel(log.WarnLevel)
	}

	inbandRules := []string{}
	nativeInbandRules := []string{}
	outofbandRules := []string{}
	nativeOutofbandRules := []string{}
	InChan := make(chan appsec.ParsedRequest)
	// buffered so handleRequest's synchronous sends never block; the harness drains afterwards
	OutChan := make(chan pipeline.Event, 128)

	logger := log.WithField("test", test.name)

	//build rules
	for ridx, rule := range test.inband_rules {
		strRule, _, err := rule.Convert(appsec_rule.ModsecurityRuleType, rule.Name, "test-rule", ridx)
		if err != nil {
			t.Fatalf("failed compilation of rule %d/%d of %s : %s", ridx, len(test.inband_rules), test.name, err)
		}
		inbandRules = append(inbandRules, strRule)
	}

	nativeInbandRules = append(nativeInbandRules, test.inband_native_rules...)
	nativeOutofbandRules = append(nativeOutofbandRules, test.outofband_native_rules...)
	for ridx, rule := range test.outofband_rules {
		strRule, _, err := rule.Convert(appsec_rule.ModsecurityRuleType, rule.Name, "test-rule", ridx)
		if err != nil {
			t.Fatalf("failed compilation of rule %d/%d of %s : %s", ridx, len(test.outofband_rules), test.name, err)
		}
		outofbandRules = append(outofbandRules, strRule)
	}

	appsecCfg := appsec.AppsecConfig{
		Logger:                 logger,
		OnLoad:                 test.on_load,
		PreEval:                test.pre_eval,
		PostEval:               test.post_eval,
		OnMatch:                test.on_match,
		OnChallenge:            test.on_challenge,
		BouncerBlockedHTTPCode: test.BouncerBlockedHTTPCode,
		UserBlockedHTTPCode:    test.UserBlockedHTTPCode,
		UserPassedHTTPCode:     test.UserPassedHTTPCode,
		DefaultRemediation:     test.DefaultRemediation,
		DefaultPassAction:      test.DefaultPassAction,
	}

	// Set phase-scoped hooks if any are provided
	if len(test.inband_on_match) > 0 || len(test.inband_pre_eval) > 0 || len(test.inband_post_eval) > 0 || len(test.inband_on_challenge) > 0 {
		appsecCfg.InBand = &appsec.AppsecPhaseConfig{
			OnMatch:     test.inband_on_match,
			PreEval:     test.inband_pre_eval,
			PostEval:    test.inband_post_eval,
			OnChallenge: test.inband_on_challenge,
		}
	}

	if len(test.outofband_on_match) > 0 || len(test.outofband_pre_eval) > 0 || len(test.outofband_post_eval) > 0 {
		appsecCfg.OutOfBand = &appsec.AppsecPhaseConfig{
			OnMatch:  test.outofband_on_match,
			PreEval:  test.outofband_pre_eval,
			PostEval: test.outofband_post_eval,
		}
	}

	hub := cwhub.Hub{}
	AppsecRuntime, err := appsecCfg.Build(t.Context(), &hub)
	if err != nil {
		if !test.expected_load_ok {
			return
		}
		t.Fatalf("unable to build appsec runtime : %s", err)
	}
	for ref, schemaYAML := range test.schemas {
		if err := AppsecRuntime.RequestValidator.LoadSchema(ref, schemaYAML, nil); err != nil {
			t.Fatalf("unable to load schema %q: %s", ref, err)
		}
	}
	AppsecRuntime.InBandRules = []appsec.AppsecCollection{{Rules: inbandRules, NativeRules: nativeInbandRules}}
	AppsecRuntime.OutOfBandRules = []appsec.AppsecCollection{{Rules: outofbandRules, NativeRules: nativeOutofbandRules}}

	// Same order as config.go: on_load runs before the runners build their engines.
	if err := AppsecRuntime.ProcessOnLoadRules(); err != nil {
		if !test.expected_load_ok {
			return
		}
		t.Fatalf("unable to process on_load rules : %s", err)
	}

	// Hooks using SendChallenge() or on_challenge hooks require the WASM
	// challenge runtime; mirror what pkg/acquisition/modules/appsec/config.go
	// does in production. We share a single runtime across tests — building
	// one is expensive (~15-20s for WASM obfuscator warm-up), and none of the
	// tests mutate runtime-level state like default difficulty.
	if AppsecRuntime.NeedWASMVM {
		AppsecRuntime.ChallengeRuntime = getSharedChallengeRuntime(t)
	}
	appsecRunnerUUID := uuid.New().String()
	//we copy AppsecRutime for each runner
	wrt := *AppsecRuntime
	wrt.Logger = logger
	// mirror production wiring (run.go / config.go) so challenge lifecycle
	// events are emitted on the same channel the harness collects from.
	wrt.OutChan = OutChan
	wrt.Labels = map[string]string{"foo": "bar"}

	mux, urlx, teardown := setupLapi()
	defer teardown()

	apiURL, err := url.Parse(urlx + "/")
	require.NoError(t, err)

	client := apiclient.NewClient(&apiclient.Config{
		MachineID:     "test_login",
		Password:      "test_password",
		URL:           apiURL,
		VersionPrefix: "v1",
	})

	mux.HandleFunc("/watchers/login", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)

		_, err := w.Write([]byte(`{"code": 200, "expire": "2030-01-02T15:04:05Z", "token": "oklol"}`))
		assert.NoError(t, err)
	})

	mux.HandleFunc("/allowlists", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("with_content") != "true" {
			t.Error("with_content not set")
		}
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(`[{"allowlist_id":"xxxx","console_managed":false,"created_at":"2025-02-11T14:47:35.839Z","description":"test_desc2",
		"items":[{"created_at":"2025-02-12T09:32:53.939Z","description":"sdfsdaf","expiration":"0001-01-01T00:00:00.000Z","value":"5.4.3.2"},
		{"created_at":"2025-02-12T09:32:53.939Z","description":"sdfsdaf","expiration":"0001-01-01T00:00:00.000Z","value":"5.4.4.0/24"}]}]`))
		assert.NoError(t, err)
	})

	allowlistClient := allowlists.NewAppsecAllowlist(logger)

	err = allowlistClient.Start(t.Context(), client)
	require.NoError(t, err)
	runner := AppsecRunner{
		inChan:                 InChan,
		UUID:                   appsecRunnerUUID,
		logger:                 logger,
		AppsecRuntime:          &wrt,
		Labels:                 map[string]string{"foo": "bar"},
		appsecAllowlistsClient: allowlistClient,
	}

	err = runner.InitInBand("/tmp/")
	if err == nil {
		err = runner.InitOutOfBand("/tmp/")
	}
	if err != nil {
		if !test.expected_load_ok {
			return
		}
		t.Fatalf("unable to initialize runner : %s", err)
	}
	if !test.expected_load_ok {
		t.Fatal("expected load to fail but it didn't")
	}

	if test.afterload_asserts != nil {
		//afterload asserts are just to evaluate the state of the runner after the rules have been loaded
		//if it's present, don't try to process requests
		test.afterload_asserts(runner)
		return
	}

	input := test.input_request
	if input.HookRequest == nil {
		// mirrors NewParsedRequest, which the literal requests bypass
		input.HookRequest = hookreq.New(input.HTTPRequest)
	}
	// buffered so handleRequest's synchronous sends never block; drained below
	input.ResponseChannel = make(chan appsec.AppsecTempResponse, 128)

	responses := []appsec.AppsecTempResponse{}
	events := []pipeline.Event{}

	// Both phases run synchronously here: once they return, every response and event they emit
	// has already been buffered, so we can drain both channels deterministically without relying
	// on a timer (which used to deadlock when a slow request outran the idle timeout).
	if job := runner.handleRequest(t.Context(), &input); job != nil {
		runner.handleOutOfBand(t.Context(), job)
	}

	for draining := true; draining; {
		select {
		case r := <-input.ResponseChannel:
			responses = append(responses, r)
		case e := <-OutChan:
			events = append(events, e)
		default:
			draining = false
		}
	}

	require.NotEmpty(t, responses)
	httpStatus, appsecResponse := AppsecRuntime.GenerateResponse(responses[0], logger)
	log.Infof("events : %s", spew.Sdump(events))
	log.Infof("responses : %s", spew.Sdump(responses))
	test.output_asserts(events, responses, appsecResponse, httpStatus)
}
