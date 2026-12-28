package csconfig

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/crowdsecurity/go-cs-lib/cstest"
)

func TestLoadLocalApiClientCfg(t *testing.T) {
	tests := []struct {
		name        string
		input       *LocalApiClientCfg
		expected    *ApiCredentialsCfg
		expectedErr string
	}{
		{
			name: "basic valid configuration",
			input: &LocalApiClientCfg{
				CredentialsFilePath: "./testdata/lapi-secrets.yaml",
			},
			expected: &ApiCredentialsCfg{
				URL:      "http://localhost:8080/",
				Login:    "test",
				Password: "testpassword",
			},
		},
		{
			name: "invalid configuration",
			input: &LocalApiClientCfg{
				CredentialsFilePath: "./testdata/bad_lapi-secrets.yaml",
			},
			expected:    &ApiCredentialsCfg{},
			expectedErr: "field unknown_key not found in type csconfig.ApiCredentialsCfg",
		},
		{
			name: "invalid configuration filepath",
			input: &LocalApiClientCfg{
				CredentialsFilePath: "./testdata/nonexist_lapi-secrets.yaml",
			},
			expected:    nil,
			expectedErr: "open ./testdata/nonexist_lapi-secrets.yaml: " + cstest.FileNotFoundMessage,
		},
		{
			name: "valid configuration with insecure skip verify",
			input: &LocalApiClientCfg{
				CredentialsFilePath: "./testdata/lapi-secrets.yaml",
				InsecureSkipVerify:  new(false),
			},
			expected: &ApiCredentialsCfg{
				URL:      "http://localhost:8080/",
				Login:    "test",
				Password: "testpassword",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.input.Load()
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			if tc.expectedErr != "" {
				return
			}

			assert.Equal(t, tc.expected, tc.input.Credentials)
		})
	}
}

func TestLoadOnlineApiClientCfg(t *testing.T) {
	tests := []struct {
		name        string
		input       *OnlineApiClientCfg
		expected    *ApiCredentialsCfg
		expectedErr string
	}{
		{
			name: "basic valid configuration",
			input: &OnlineApiClientCfg{
				CredentialsFilePath: "./testdata/online-api-secrets.yaml",
			},
			expected: &ApiCredentialsCfg{
				URL:      "http://crowdsec.api",
				Login:    "test",
				Password: "testpassword",
				PapiURL:  PAPIBaseURL,
			},
		},
		{
			name: "invalid configuration",
			input: &OnlineApiClientCfg{
				CredentialsFilePath: "./testdata/bad_lapi-secrets.yaml",
			},
			expected:    &ApiCredentialsCfg{},
			expectedErr: "failed to parse api server credentials",
		},
		{
			name: "missing field configuration",
			input: &OnlineApiClientCfg{
				CredentialsFilePath: "./testdata/bad_online-api-secrets.yaml",
			},
			expected: nil,
		},
		{
			name: "invalid configuration filepath",
			input: &OnlineApiClientCfg{
				CredentialsFilePath: "./testdata/nonexist_online-api-secrets.yaml",
			},
			expected:    &ApiCredentialsCfg{},
			expectedErr: "open ./testdata/nonexist_online-api-secrets.yaml: " + cstest.FileNotFoundMessage,
		},
		{
			name: "configuration with env vars",
			input: &OnlineApiClientCfg{
				CredentialsFilePath: "./testdata/online-api-secrets-envvar.yaml",
			},
			expected: &ApiCredentialsCfg{
				URL:      "http://crowdsec.api",
				Login:    "test",
				Password: "testpassword",
				PapiURL:  PAPIBaseURL,
			},
		},
	}

	t.Setenv("TEST_ONLINE_API_LOGIN", "test")
	t.Setenv("TEST_ONLINE_API_PASSWORD", "testpassword")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.input.Load()
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			if tc.expectedErr != "" {
				return
			}

			assert.Equal(t, tc.expected, tc.input.Credentials)
		})
	}
}

func TestLoadAPIServer(t *testing.T) {
	tmpLAPI := &LocalApiServerCfg{
		ProfilesPath: "./testdata/profiles.yaml",
	}
	err := tmpLAPI.LoadProfiles()
	require.NoError(t, err)

	logLevel := log.InfoLevel
	config := &Config{}
	fcontent, err := os.ReadFile("./testdata/config.yaml")
	require.NoError(t, err)

	configData := os.ExpandEnv(string(fcontent))

	dec := yaml.NewDecoder(strings.NewReader(configData))
	dec.KnownFields(true)

	err = dec.Decode(&config)
	require.NoError(t, err)

	tests := []struct {
		name        string
		input       *Config
		expected    *LocalApiServerCfg
		expectedErr string
	}{
		{
			name: "basic valid configuration",
			input: &Config{
				Self: []byte(configData),
				API: &APICfg{
					Server: &LocalApiServerCfg{
						ListenURI: "http://crowdsec.api",
						OnlineClient: &OnlineApiClientCfg{
							CredentialsFilePath: "./testdata/online-api-secrets.yaml",
						},
						ProfilesPath: "./testdata/profiles.yaml",
						PapiLogLevel: logLevel,
					},
				},
				DbConfig: &DatabaseCfg{
					Type:   "sqlite",
					DbPath: "./testdata/test.db",
				},
				Common: &CommonCfg{
					LogConfig: LogConfig{
						LogDir:   "./testdata",
						LogMedia: "stdout",
					},
				},
				DisableAPI: false,
			},
			expected: &LocalApiServerCfg{
				Enable:    new(true),
				ListenURI: "http://crowdsec.api",
				TLS:       nil,
				DbConfig: &DatabaseCfg{
					DbPath:           "./testdata/test.db",
					Type:             "sqlite",
					MaxOpenConns:     DEFAULT_MAX_OPEN_CONNS,
					UseWal:           new(true), // autodetected
					DecisionBulkSize: defaultDecisionBulkSize,
				},
				ConsoleConfigPath: DefaultConfigPath("console.yaml"),
				ConsoleConfig: &ConsoleConfig{
					ShareManualDecisions:  new(false),
					ShareTaintedScenarios: new(true),
					ShareCustomScenarios:  new(true),
					ShareContext:          new(false),
				},
				OnlineClient: &OnlineApiClientCfg{
					CredentialsFilePath: "./testdata/online-api-secrets.yaml",
					Credentials: &ApiCredentialsCfg{
						URL:      "http://crowdsec.api",
						Login:    "test",
						Password: "testpassword",
						PapiURL:  PAPIBaseURL,
					},
					Sharing: new(true),
					PullConfig: CapiPullConfig{
						Community:  new(true),
						Blocklists: new(true),
					},
				},
				Profiles:               tmpLAPI.Profiles,
				ProfilesPath:           "./testdata/profiles.yaml",
				UseForwardedForHeaders: false,
				PapiLogLevel:           logLevel,
				AutoRegister: &LocalAPIAutoRegisterCfg{
					Enable:              new(false),
					Token:               "",
					AllowedRanges:       nil,
					AllowedRangesParsed: nil,
				},
				DecisionsStream: &DecisionsStreamCfg{
					PageSize:     DefaultDecisionsStreamPageSize,
					MaxQueueWait: DefaultDecisionsStreamMaxQueueWait,
				},
			},
		},
		{
			name: "basic invalid configuration",
			input: &Config{
				Self: []byte(configData),
				API: &APICfg{
					Server: &LocalApiServerCfg{
						ListenURI: "http://crowdsec.api",
					},
				},
				Common: &CommonCfg{
					LogConfig: LogConfig{
						LogDir:   "./testdata/",
						LogMedia: "stdout",
					},
				},
				DisableAPI: false,
			},
			expected: &LocalApiServerCfg{
				Enable:       new(true),
				PapiLogLevel: logLevel,
			},
			expectedErr: "no database configuration provided",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.input.LoadAPIServer(false, false)
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			if tc.expectedErr != "" {
				return
			}

			assert.Equal(t, tc.expected, tc.input.API.Server)
		})
	}
}

func TestLoadAPIServerTrustedProxiesWarning(t *testing.T) {
	const warning = "trusted_proxies is not set"

	tests := []struct {
		name     string
		input    string
		inCli    bool
		wantWarn bool
	}{
		{name: "headers not used", input: ""},
		{name: "headers used, no proxies", input: "use_forwarded_for_headers: true", wantWarn: true},
		{name: "headers used, no proxies, trusted_ips set", input: "{use_forwarded_for_headers: true, trusted_ips: [10.0.0.1]}", wantWarn: true},
		{name: "headers used, no proxies, in cscli", input: "use_forwarded_for_headers: true", inCli: true},
		{name: "headers used, with proxies", input: "{use_forwarded_for_headers: true, trusted_proxies: [10.0.0.1]}"},
		{name: "only proxies", input: "trusted_proxies: [10.0.0.1]"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := &LocalApiServerCfg{}
			require.NoError(t, yaml.Unmarshal([]byte(tc.input), server))
			server.ListenURI = "127.0.0.1:8080"
			server.ProfilesPath = "./testdata/profiles.yaml"

			cfg := &Config{
				API:      &APICfg{Server: server},
				DbConfig: &DatabaseCfg{Type: "sqlite", DbPath: "./testdata/test.db"},
				Common:   &CommonCfg{},
			}

			oldHooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
			t.Cleanup(func() { log.StandardLogger().ReplaceHooks(oldHooks) })

			hook := logtest.NewGlobal()

			require.NoError(t, cfg.LoadAPIServer(tc.inCli, false))

			warned := false

			for _, entry := range hook.AllEntries() {
				if entry.Level == log.WarnLevel && strings.Contains(entry.Message, warning) {
					warned = true
				}
			}

			require.Equal(t, tc.wantWarn, warned)
		})
	}
}

func TestLoadDecisionsStream(t *testing.T) {
	tests := []struct {
		name  string
		input *DecisionsStreamCfg
		want  int
	}{
		{"section unset", nil, DefaultDecisionsStreamPageSize},
		{"page_size unset", &DecisionsStreamCfg{}, DefaultDecisionsStreamPageSize},
		{"page_size set", &DecisionsStreamCfg{PageSize: 5000}, 5000},
		// left as is, so the controller can warn about it
		{"page_size negative", &DecisionsStreamCfg{PageSize: -1}, -1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := LocalApiServerCfg{DecisionsStream: tc.input}
			cfg.LoadDecisionsStream()
			require.Equal(t, tc.want, cfg.DecisionsStream.PageSize)
		})
	}
}

func TestLoadDecisionsStreamMaxQueueWait(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  time.Duration
	}{
		{"section unset", "", DefaultDecisionsStreamMaxQueueWait},
		{"max_queue_wait unset", "decisions_stream: {}", DefaultDecisionsStreamMaxQueueWait},
		{"max_queue_wait set", "decisions_stream: {max_queue_wait: 30s}", 30 * time.Second},
		// left as is, so the controller can warn about it
		{"max_queue_wait negative", "decisions_stream: {max_queue_wait: -1s}", -time.Second},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg LocalApiServerCfg
			require.NoError(t, yaml.Unmarshal([]byte(tc.input), &cfg))
			cfg.LoadDecisionsStream()
			require.Equal(t, tc.want, cfg.DecisionsStream.MaxQueueWait)
		})
	}
}

func TestParseCapiWhitelists(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expected    *CapiWhitelist
		expectedErr string
	}{
		{
			name:  "empty file",
			input: "",
			expected: &CapiWhitelist{
				Ips:   []netip.Addr{},
				Cidrs: []netip.Prefix{},
			},
			expectedErr: "empty file",
		},
		{
			name:  "empty ip and cidr",
			input: `{"ips": [], "cidrs": []}`,
			expected: &CapiWhitelist{
				Ips:   []netip.Addr{},
				Cidrs: []netip.Prefix{},
			},
		},
		{
			name:  "some ip",
			input: `{"ips": ["1.2.3.4"]}`,
			expected: &CapiWhitelist{
				Ips:   []netip.Addr{netip.MustParseAddr("1.2.3.4")},
				Cidrs: []netip.Prefix{},
			},
		},
		{
			name:  "some cidr",
			input: `{"cidrs": ["1.2.3.0/24"]}`,
			expected: &CapiWhitelist{
				Ips:   []netip.Addr{},
				Cidrs: []netip.Prefix{netip.MustParsePrefix("1.2.3.0/24")},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wl, err := parseCapiWhitelists(strings.NewReader(tc.input))
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			if tc.expectedErr != "" {
				return
			}

			assert.Equal(t, tc.expected, wl)
		})
	}
}
