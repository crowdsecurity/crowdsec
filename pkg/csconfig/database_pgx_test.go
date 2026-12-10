package csconfig

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestPostgresConnectionStringRoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		cfg      DatabaseCfg
		host     string
		user     string
		dbname   string
		password string
	}{
		{
			name: "plain",
			cfg:  DatabaseCfg{Host: "db", Port: 5432, User: "crowdsec", DbName: "crowdsec", Password: "secret"},
			host: "db", user: "crowdsec", dbname: "crowdsec", password: "secret",
		},
		{
			name: "backslashes",
			cfg:  DatabaseCfg{Host: "db", Port: 5432, User: `dom\user`, DbName: "crowdsec", Password: `p\ass\\w\`},
			host: "db", user: `dom\user`, dbname: "crowdsec", password: `p\ass\\w\`,
		},
		{
			name: "quotes and spaces",
			cfg:  DatabaseCfg{Host: "db", Port: 5432, User: "crowdsec", DbName: "my db", Password: `it's a "pass"`},
			host: "db", user: "crowdsec", dbname: "my db", password: `it's a "pass"`,
		},
		{
			name: "empty password does not swallow sslmode",
			cfg:  DatabaseCfg{Host: "db", Port: 5432, User: "crowdsec", DbName: "crowdsec", SSLMode: "disable"},
			host: "db", user: "crowdsec", dbname: "crowdsec", password: "",
		},
		{
			name: "socket",
			cfg:  DatabaseCfg{DbPath: "/run/postgresql", User: "crowdsec", DbName: "crowdsec", Password: `a\b`},
			host: "/run/postgresql", user: "crowdsec", dbname: "crowdsec", password: `a\b`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Type = "postgresql"
			if tc.cfg.SSLMode == "" {
				tc.cfg.SSLMode = "disable"
			}

			connString, err := tc.cfg.ConnectionString()
			require.NoError(t, err)

			parsed, err := pgconn.ParseConfig(connString)
			require.NoError(t, err)
			require.Equal(t, tc.host, parsed.Host)
			require.Equal(t, tc.user, parsed.User)
			require.Equal(t, tc.dbname, parsed.Database)
			require.Equal(t, tc.password, parsed.Password)
			require.Nil(t, parsed.TLSConfig, "sslmode=disable must be kept")
		})
	}
}

func TestPostgresConnectionStringCertPath(t *testing.T) {
	cfg := DatabaseCfg{
		Type: "postgresql", Host: "db", Port: 5432, User: "crowdsec", DbName: "crowdsec",
		SSLMode: "verify-ca", SSLCACert: `C:\ProgramData\CrowdSec\ca.pem`,
	}

	connString, err := cfg.ConnectionString()
	require.NoError(t, err)

	// the file does not exist: the error shows the path pgx tried to open
	_, err = pgconn.ParseConfig(connString)
	require.ErrorContains(t, err, `open C:\ProgramData\CrowdSec\ca.pem`)
}
