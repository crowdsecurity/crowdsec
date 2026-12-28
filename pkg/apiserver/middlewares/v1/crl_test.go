package v1

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &testCA{cert: cert, key: key}
}

// crl returns a PEM-encoded CRL that revokes the given serial numbers.
func (ca *testCA) crl(t *testing.T, serials ...int64) []byte {
	t.Helper()

	tmpl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
	}

	for _, serial := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   big.NewInt(serial),
			RevocationTime: time.Now().Add(-time.Minute),
		})
	}

	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func damagedCRLs(t *testing.T, ca *testCA) map[string][]byte {
	t.Helper()

	crl1 := ca.crl(t, 101)
	crl2 := ca.crl(t, 102)
	block, _ := pem.Decode(crl1)

	return map[string][]byte{
		"empty file":              {},
		"raw DER":                 block.Bytes,
		"not a CRL":               pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte("garbage")}),
		"only block truncated":    crl1[:len(crl1)/2],
		"last block truncated":    append(bytes.Clone(crl1), crl2[:len(crl2)/2]...),
		"last header truncated":   append(bytes.Clone(crl1), "-----BEGIN"...),
		"first block missing end": append(bytes.Clone(crl1[:len(crl1)/2]), append([]byte("\n"), crl2...)...),
	}
}

func TestCRLCheckerKeepsPreviousOnDamagedFile(t *testing.T) {
	ca := newTestCA(t)
	logger := log.NewEntry(log.New())

	for name, damaged := range damagedCRLs(t, ca) {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crl.pem")
			loads := 0

			// refresh() is throttled, pretend the last load was a while ago
			update := func(cc *CRLChecker, content []byte) {
				require.NoError(t, os.WriteFile(path, content, 0o600))

				cc.lastLoad = time.Now().Add(-time.Minute)
			}

			requireRevoked := func(cc *CRLChecker, serial int64, expected bool) {
				t.Helper()

				revoked, checked := cc.isRevokedBy(&x509.Certificate{SerialNumber: big.NewInt(serial)}, ca.cert)
				require.True(t, checked)
				require.Equal(t, expected, revoked, "serial %d", serial)
			}

			good := append(ca.crl(t, 101), ca.crl(t, 102)...)
			require.NoError(t, os.WriteFile(path, good, 0o600))

			cc, err := NewCRLChecker(path, func() { loads++ }, logger)
			require.NoError(t, err)

			update(cc, damaged)
			requireRevoked(cc, 101, true)
			requireRevoked(cc, 102, true)
			requireRevoked(cc, 103, false)
			require.Equal(t, 1, loads, "a damaged file must not count as a load")

			// a valid file is picked up again
			update(cc, ca.crl(t, 101, 102, 103))
			requireRevoked(cc, 103, true)
			require.Equal(t, 2, loads)
		})
	}
}

func TestNewCRLCheckerDamagedFile(t *testing.T) {
	for name, damaged := range damagedCRLs(t, newTestCA(t)) {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crl.pem")
			require.NoError(t, os.WriteFile(path, damaged, 0o600))

			_, err := NewCRLChecker(path, func() {}, log.NewEntry(log.New()))
			require.ErrorContains(t, err, "could not parse file")
		})
	}
}

func TestNewCRLCheckerValidFile(t *testing.T) {
	ca := newTestCA(t)

	tests := map[string][]byte{
		"no revoked certificates": ca.crl(t),
		// "openssl crl -text" writes a description before the block
		"text around blocks": append([]byte("Certificate Revocation List (CRL):\n    Version 2\n"), append(ca.crl(t, 101), "\ntrailing text\n"...)...),
		"CRLF line endings":  bytes.ReplaceAll(ca.crl(t, 101), []byte("\n"), []byte("\r\n")),
	}

	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crl.pem")
			require.NoError(t, os.WriteFile(path, content, 0o600))

			cc, err := NewCRLChecker(path, func() {}, log.NewEntry(log.New()))
			require.NoError(t, err)
			require.Len(t, cc.crls, 1)
		})
	}
}
