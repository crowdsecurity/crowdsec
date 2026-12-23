package webbotauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"

	"github.com/dunglas/httpsfv"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

var b64 = base64.RawURLEncoding.EncodeToString

// jwkOf renders pub as a JWK map; tests add or override members before marshaling.
func jwkOf(t *testing.T, pub crypto.PublicKey) map[string]any {
	t.Helper()

	var m map[string]any
	require.NoError(t, json.Unmarshal(mustJSON(t, jose.JSONWebKey{Key: pub}), &m))

	return m
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()

	b, err := json.Marshal(v)
	require.NoError(t, err)

	return b
}

// Generated once: RSA key generation is slow.
var (
	genOnce            sync.Once
	genEd              ed25519.PrivateKey
	genRSA, genRSA1024 *rsa.PrivateKey
	genP256, genP384   *ecdsa.PrivateKey
	genP521            *ecdsa.PrivateKey
)

func genKeys(t *testing.T) {
	t.Helper()

	genOnce.Do(func() {
		var err error

		_, genEd, err = ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)

		genRSA, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		genRSA1024, err = rsa.GenerateKey(rand.Reader, 1024)
		require.NoError(t, err)

		genP256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		genP384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)

		genP521, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)
	})
}

func mustInnerList(t *testing.T, s string) httpsfv.InnerList {
	t.Helper()

	d, err := httpsfv.UnmarshalDictionary([]string{"x=" + s})
	require.NoError(t, err)

	m, _ := d.Get("x")
	il, ok := m.(httpsfv.InnerList)
	require.True(t, ok)

	return il
}
