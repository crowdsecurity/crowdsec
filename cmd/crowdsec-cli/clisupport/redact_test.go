package clisupport

import (
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/crowdsecurity/crowdsec/pkg/acquisition/registry"
	"github.com/crowdsecurity/crowdsec/pkg/cwversion/component"
)

type redactTest struct {
	name     string
	input    string
	expected string
}

func runRedactTests(t *testing.T, redact func([]byte) ([]byte, error), tests []redactTest) {
	t.Helper()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			redacted, err := redact([]byte(tc.input))
			require.NoError(t, err)
			require.Equal(t, tc.expected[1:], string(redacted))
		})
	}
}

func TestRedactMainConfig(t *testing.T) {
	runRedactTests(t, redactMainConfig, []redactTest{
		{
			name: "only credentials are redacted",
			input: `
db_config:
  type: postgresql
  user: s3cret
  password: "s3cret"
  host: s3cret
  flush:
    agents_autodelete:
      login_password: 30d
      api_key: 60d
plugin_config:
  user: nobody
api:
  cti:
    key: s3cret
  server:
    listen_uri: 127.0.0.1:8080
    auto_registration:
      enabled: true
      token: s3cret
      allowed_ranges: [10.0.0.0/8]
`,
			expected: `
db_config:
  type: postgresql
  user: '****REDACTED****'
  password: '****REDACTED****'
  host: '****REDACTED****'
  flush:
    agents_autodelete:
      login_password: 30d
      api_key: 60d
plugin_config:
  user: nobody
api:
  cti:
    key: '****REDACTED****'
  server:
    listen_uri: 127.0.0.1:8080
    auto_registration:
      enabled: true
      token: '****REDACTED****'
      allowed_ranges: [10.0.0.0/8]
`,
		},
		{
			name: "unset values stay visible",
			input: `
db_config:
  user:
  password: ""
`,
			expected: `
db_config:
  user:
  password: ""
`,
		},
		{
			name: "misspelled and misplaced fields",
			input: `
db_config:
  pasword: s3cret
password: s3cret
`,
			expected: `
db_config:
  pasword: '****REDACTED****'
password: '****REDACTED****'
`,
		},
		{
			name: "merge key",
			input: `
db_config:
  <<: &db
    type: mysql
    password: s3cret
`,
			expected: `
db_config:
  !!merge <<: &db
    type: mysql
    password: '****REDACTED****'
`,
		},
	})
}

func TestRedactAcquisition(t *testing.T) {
	runRedactTests(t, redactAcquisition, []redactTest{
		{
			name: "every document, keeping header names",
			input: `
source: http
listen_addr: 127.0.0.1:8081
basic_auth: {username: s3cret, password: s3cret}
headers:
  X-Api-Key: s3cret
labels:
  type: nginx
---
source: loki
url: https://s3cret:s3c@ret@loki.example.com/path
headers:
  Authorization: >-
    Bearer
    s3cret
auth:
  username: s3cret
  password: |
    s3cret
---
source: victorialogs
headers:
  Authorization: s3cret
auth:
  username: s3cret
  password: s3cret
`,
			expected: `
source: http
listen_addr: 127.0.0.1:8081
basic_auth: {username: '****REDACTED****', password: '****REDACTED****'}
headers:
  X-Api-Key: '****REDACTED****'
labels:
  type: nginx
---
source: loki
url: https://****REDACTED****@loki.example.com/path
headers:
  Authorization: '****REDACTED****'
auth:
  username: '****REDACTED****'
  password: '****REDACTED****'
---
source: victorialogs
headers:
  Authorization: '****REDACTED****'
auth:
  username: '****REDACTED****'
  password: '****REDACTED****'
`,
		},
		{
			name: "legacy documents without a source",
			input: `
filenames:
  - /var/log/syslog
labels:
  type: syslog
---
journalctl_filter: ["_SYSTEMD_UNIT=ssh.service"]
`,
			expected: `
filenames:
  - /var/log/syslog
labels:
  type: syslog
---
journalctl_filter: ["_SYSTEMD_UNIT=ssh.service"]
`,
		},
		{
			name: "unknown source, only common fields are readable",
			input: `
source: foobar
labels:
  type: syslog
something:
  - s3cret
`,
			expected: `
source: foobar
labels:
  type: syslog
something:
  - '****REDACTED****'
`,
		},
		{
			name: "comments",
			input: `
# password: s3cret
source: file # token: s3cret
filename: /var/log/syslog
#headers:
#  Authorization: Bearer s3cret
`,
			expected: `
source: file
filename: /var/log/syslog
`,
		},
		{
			name: "anchor defined in a harmless field",
			input: `
source: loki
labels:
  type: &shared s3cret
auth:
  password: *shared
`,
			expected: `
source: loki
labels:
  type: &shared '****REDACTED****'
auth:
  password: '****REDACTED****'
`,
		},
		{
			name: "self-referencing anchor",
			input: `
source: loki
headers: &h
  a: s3cret
  b: *h
`,
			expected: `
source: loki
headers: &h
  a: '****REDACTED****'
  b: '****REDACTED****'
`,
		},
		{
			name: "invalid document does not leak through the content or the error",
			input: `
source: file
---
password: *s3cret
`,
			expected: `
source: file
# invalid YAML: the rest of the file can't be redacted and was omitted
`,
		},
	})
}

func TestLogRedactor(t *testing.T) {
	// longer than the read buffer, and no trailing newline
	padding := strings.Repeat("x", 100_000)
	input := padding + ` msg="Connecting to http://s3cret:s3cret@127.0.0.1:3100/loki"` + "\n\nmail=foo@example.com url=http://example.com/a@b"
	expected := padding + ` msg="Connecting to http://****REDACTED****@127.0.0.1:3100/loki"` + "\n\nmail=foo@example.com url=http://example.com/a@b"

	redacted, err := io.ReadAll(newLogRedactor(strings.NewReader(input)))
	require.NoError(t, err)
	require.Equal(t, expected, string(redacted))
}

// The shipped configuration must remain readable: a redacted value here means that a
// field is not reached through the types.
func TestRedactDefaultConfig(t *testing.T) {
	content, err := os.ReadFile("../../../config/config.yaml")
	require.NoError(t, err)

	redacted, err := redactMainConfig(content)
	require.NoError(t, err)
	require.NotContains(t, string(redacted), redactedValue)

	var before, after map[string]any

	require.NoError(t, yaml.Unmarshal(content, &before))
	require.NoError(t, yaml.Unmarshal(redacted, &after))
	require.Equal(t, before, after)
}

// A new datasource must expose its configuration type, or most of it will be redacted.
func TestDatasourceConfigTypes(t *testing.T) {
	for name, built := range component.Built {
		module, isDatasource := strings.CutPrefix(name, "datasource_")
		if !isDatasource || !built {
			continue
		}

		t.Run(module, func(t *testing.T) {
			factory, err := registry.LookupFactory(module)
			require.NoError(t, err)

			source := factory()
			if module == "wineventlog" && source.CanRun() != nil {
				t.Skip("stub on this platform")
			}

			configType := datasourceConfigType(reflect.TypeOf(source))
			require.NotNil(t, configType)
			require.NotNil(t, fieldType(configType, "source"))
		})
	}
}
