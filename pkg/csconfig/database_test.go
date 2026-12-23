package csconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/cstest"
)

func TestLoadDBConfig(t *testing.T) {
	tests := []struct {
		name        string
		input       *Config
		expected    *DatabaseCfg
		expectedErr string
	}{
		{
			name: "basic valid configuration",
			input: &Config{
				DbConfig: &DatabaseCfg{
					Type:         "sqlite",
					DbPath:       "./testdata/test.db",
					MaxOpenConns: 10,
				},
				Cscli: &CscliCfg{},
				API: &APICfg{
					Server: &LocalApiServerCfg{},
				},
			},
			expected: &DatabaseCfg{
				Type:             "sqlite",
				DbPath:           "./testdata/test.db",
				MaxOpenConns:     10,
				UseWal:           new(true),
				DecisionBulkSize: defaultDecisionBulkSize,
			},
		},
		{
			name:        "no configuration path",
			input:       &Config{},
			expected:    nil,
			expectedErr: "no database configuration provided",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.input.LoadDBConfig(false)
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			if tc.expectedErr != "" {
				return
			}

			assert.Equal(t, tc.expected, tc.input.DbConfig)
		})
	}
}

// writeClientPair writes a self-signed client certificate with the given serial
// and its key to dir. It returns the paths of both files.
func writeClientPair(t *testing.T, dir string, serial int64) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "crowdsec"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")

	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))

	return certPath, keyPath
}

func mysqlCfg(certPath, keyPath string) *DatabaseCfg {
	return &DatabaseCfg{
		Type:          "mysql",
		User:          "crowdsec",
		Password:      "secret",
		DbName:        "crowdsec",
		Host:          "127.0.0.1",
		Port:          3306,
		SSLClientCert: certPath,
		SSLClientKey:  keyPath,
	}
}

// leafSerial returns the serial number of the leaf certificate the TLS config
// offers to a peer.
func leafSerial(t *testing.T, cfg *tls.Config) int64 {
	t.Helper()

	cert, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
	require.NoError(t, err)
	require.NotEmpty(t, cert.Certificate, "the TLS config offered no client certificate")

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)

	return leaf.SerialNumber.Int64()
}

// TestMySQLClientCertificateRotation checks that a renewed client certificate is
// picked up without a restart.
//
// The mysql driver resolves the registered tls.Config only once, when the DSN is
// parsed, and clones it for every connection. A certificate baked into
// tls.Config.Certificates is therefore pinned for the lifetime of the pool, so a
// short-lived certificate that is renewed on disk makes every later handshake
// fail with "tls: expired certificate". The fix hands the driver a
// GetClientCertificate callback that re-reads the pair, matching the behaviour
// the pgx driver already has for sslcert/sslkey.
func TestMySQLClientCertificateRotation(t *testing.T) {
	dir := t.TempDir()

	certPath, keyPath := writeClientPair(t, dir, 1)

	dsn, err := mysqlCfg(certPath, keyPath).ConnectionString()
	require.NoError(t, err)

	// The DSN must point the driver at the registered custom config.
	require.Contains(t, dsn, "tls=custom")

	parsed, err := mysql.ParseDSN(dsn)
	require.NoError(t, err)
	require.NotNil(t, parsed.TLS, "expected a TLS config for tls=custom")

	// The regression: a static certificate is captured at parse time.
	require.Empty(t, parsed.TLS.Certificates, "the client certificate must not be baked into the TLS config")
	require.NotNil(t, parsed.TLS.GetClientCertificate, "expected a dynamic client certificate callback")

	require.Equal(t, int64(1), leafSerial(t, parsed.TLS), "the first handshake must offer the initial certificate")

	// Simulate a renewal in place, the way a cert-renewer timer does it.
	writeClientPair(t, dir, 2)

	require.Equal(t, int64(2), leafSerial(t, parsed.TLS), "a handshake after renewal must offer the new certificate")

	// A pool created later must also resolve the callback.
	parsedAgain, err := mysql.ParseDSN(dsn)
	require.NoError(t, err)
	require.NotNil(t, parsedAgain.TLS)

	require.Equal(t, int64(2), leafSerial(t, parsedAgain.TLS))
}

// TestMySQLClientCertificateLoadError checks that a broken pair is still
// reported when the configuration is loaded, not on the first handshake.
func TestMySQLClientCertificateLoadError(t *testing.T) {
	dir := t.TempDir()

	certPath, _ := writeClientPair(t, dir, 1)

	keyPath := filepath.Join(dir, "missing.key")

	_, err := mysqlCfg(certPath, keyPath).ConnectionString()
	cstest.RequireErrorContains(t, err, "failed to load client cert/key pair")
}
