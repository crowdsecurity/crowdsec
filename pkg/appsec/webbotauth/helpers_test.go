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
	"math/big"
	"sync"
	"testing"

	"github.com/dunglas/httpsfv"
	"github.com/stretchr/testify/require"
)

var b64 = base64.RawURLEncoding.EncodeToString

// jwkOf renders pub as a JWK map; tests add or override members before marshaling.
func jwkOf(t *testing.T, pub crypto.PublicKey) map[string]any {
	t.Helper()

	switch k := pub.(type) {
	case ed25519.PublicKey:
		return map[string]any{"kty": "OKP", "crv": crvEd25519, "x": b64(k)}
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		raw, err := k.Bytes()
		require.NoError(t, err)

		return map[string]any{"kty": "EC", "crv": k.Curve.Params().Name, "x": b64(raw[1 : 1+size]), "y": b64(raw[1+size:])}
	case *rsa.PublicKey:
		return map[string]any{"kty": "RSA", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
	}

	t.Fatalf("unexpected key type %T", pub)

	return nil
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
