package webbotauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

// RFC 9421 B.2.6: signature with test-key-ed25519 (B.1.4) over this base.
const (
	rfc9421Ed25519Priv = "MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF"
	rfc9421B26Base     = `"date": Tue, 20 Apr 2021 02:07:55 GMT
"@method": POST
"@path": /foo
"@authority": example.com
"content-type": application/json
"content-length": 18
"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`
	rfc9421B26Sig = "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
)

func TestVerifySignatureRFC9421B26(t *testing.T) {
	der, err := base64.StdEncoding.DecodeString(rfc9421Ed25519Priv)
	require.NoError(t, err)

	priv, err := x509.ParsePKCS8PrivateKey(der)
	require.NoError(t, err)

	// Built directly: ParseJWK would rightly refuse this published key.
	key := &Key{Algorithm: AlgEd25519, pub: priv.(ed25519.PrivateKey).Public()}

	sig, err := base64.StdEncoding.DecodeString(rfc9421B26Sig)
	require.NoError(t, err)

	require.NoError(t, VerifySignature(key, "", []byte(rfc9421B26Base), sig))
	require.NoError(t, VerifySignature(key, "ed25519", []byte(rfc9421B26Base), sig))
	require.ErrorIs(t, VerifySignature(key, "", []byte(rfc9421B26Base+" "), sig), ErrInvalidSignature)
}

func rawECDSA(t *testing.T, k *ecdsa.PrivateKey, digest []byte, size int) []byte {
	t.Helper()

	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	require.NoError(t, err)

	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])

	return out
}

func TestVerifySignature(t *testing.T) {
	genKeys(t)

	base := []byte("signature base")
	other := []byte("another base")

	keyFor := func(pub crypto.PublicKey, alg string) *Key {
		jwk := jwkOf(t, pub)
		if alg != "" {
			jwk["alg"] = alg
		}

		k, _, err := ParseJWK(mustJSON(t, jwk))
		require.NoError(t, err)
		require.Empty(t, k.Unsupported)

		return k
	}

	edKey := keyFor(genEd.Public(), "")
	pssKey := keyFor(genRSA.Public(), "PS512")
	v15Key := keyFor(genRSA.Public(), "RS256")
	p256Key := keyFor(genP256.Public(), "")
	p384Key := keyFor(genP384.Public(), "")

	h256 := sha256.Sum256(base)
	h384 := sha512.Sum384(base)
	h512 := sha512.Sum512(base)

	edSig := ed25519.Sign(genEd, base)

	pssSig, err := rsa.SignPSS(rand.Reader, genRSA, crypto.SHA512, h512[:], &rsa.PSSOptions{SaltLength: 64})
	require.NoError(t, err)

	pssSalt32, err := rsa.SignPSS(rand.Reader, genRSA, crypto.SHA512, h512[:], &rsa.PSSOptions{SaltLength: 32})
	require.NoError(t, err)

	v15Sig, err := rsa.SignPKCS1v15(rand.Reader, genRSA, crypto.SHA256, h256[:])
	require.NoError(t, err)

	p256Sig := rawECDSA(t, genP256, h256[:], 32)
	p384Sig := rawECDSA(t, genP384, h384[:], 48)

	p256DER, err := ecdsa.SignASN1(rand.Reader, genP256, h256[:])
	require.NoError(t, err)

	unsupported := &Key{Unsupported: "x"}

	tests := []struct {
		name    string
		key     *Key
		sigAlg  string
		base    []byte
		sig     []byte
		wantErr error
	}{
		{name: "ed25519", key: edKey, base: base, sig: edSig},
		{name: "ed25519 explicit alg", key: edKey, sigAlg: "ed25519", base: base, sig: edSig},
		{name: "ed25519 wrong base", key: edKey, base: other, sig: edSig, wantErr: ErrInvalidSignature},
		{name: "rsa-pss-sha512", key: pssKey, sigAlg: "rsa-pss-sha512", base: base, sig: pssSig},
		{name: "rsa-pss-sha512 wrong base", key: pssKey, base: other, sig: pssSig, wantErr: ErrInvalidSignature},
		{name: "rsa-pss salt length must be 64", key: pssKey, base: base, sig: pssSalt32, wantErr: ErrInvalidSignature},
		{name: "rsa-v1_5-sha256", key: v15Key, base: base, sig: v15Sig},
		{name: "rsa-v1_5-sha256 wrong base", key: v15Key, base: other, sig: v15Sig, wantErr: ErrInvalidSignature},
		{name: "PS512 key rejects v1.5 signature", key: pssKey, base: base, sig: v15Sig, wantErr: ErrInvalidSignature},
		{name: "ecdsa-p256-sha256", key: p256Key, sigAlg: "ecdsa-p256-sha256", base: base, sig: p256Sig},
		{name: "ecdsa-p256-sha256 wrong base", key: p256Key, base: other, sig: p256Sig, wantErr: ErrInvalidSignature},
		{name: "ecdsa DER rejected", key: p256Key, base: base, sig: p256DER, wantErr: ErrInvalidSignature},
		{name: "ecdsa-p384-sha384", key: p384Key, base: base, sig: p384Sig},
		// Same r and s values, but not the fixed-width encoding RFC 9421 §3.3.4 requires.
		{name: "ecdsa padded s rejected", key: p256Key, base: base, sig: append(append(append([]byte{}, p256Sig[:32]...), 0), p256Sig[32:]...), wantErr: ErrInvalidSignature},
		{name: "ecdsa-p384 truncated", key: p384Key, base: base, sig: p384Sig[:95], wantErr: ErrInvalidSignature},
		{name: "alg disagrees with key", key: edKey, sigAlg: "ecdsa-p256-sha256", base: base, sig: edSig, wantErr: ErrAlgorithmMismatch},
		{name: "alg cannot switch RSA padding", key: pssKey, sigAlg: "rsa-v1_5-sha256", base: base, sig: v15Sig, wantErr: ErrAlgorithmMismatch},
		{name: "hmac unsupported", key: edKey, sigAlg: "hmac-sha256", base: base, sig: edSig, wantErr: ErrUnsupportedAlgorithm},
		{name: "unknown alg", key: edKey, sigAlg: "EdDSA", base: base, sig: edSig, wantErr: ErrUnsupportedAlgorithm},
		{name: "unsupported key", key: unsupported, base: base, sig: edSig, wantErr: ErrUnsupportedKey},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifySignature(tc.key, tc.sigAlg, tc.base, tc.sig)
			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}

			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}
