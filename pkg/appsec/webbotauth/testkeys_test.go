package webbotauth

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

// Public keys of RFC 9421 Appendix B.1, as printed there (base64 DER). Each must land
// in specTestKeys, so a wrong thumbprint constant fails here.
var rfc9421PublicKeys = map[string]struct {
	der   string
	pkcs1 bool
}{
	"test-key-rsa": {pkcs1: true, der: "MIIBCgKCAQEAhAKYdtoeoy8zcAcR874L8cnZxKzAGwd7v36APp7Pv6Q2jdsPBRrw" +
		"WEBnez6d0UDKDwGbc6nxfEXAy5mbhgajzrw3MOEt8uA5txSKobBpKDeBLOsdJKFq" +
		"MGmXCQvEG7YemcxDTRPxAleIAgYYRjTSd/QBwVW9OwNFhekro3RtlinV0a75jfZg" +
		"kne/YiktSvLG34lw2zqXBDTC5NHROUqGTlML4PlNZS5Ri2U4aCNx2rUPRcKIlE0P" +
		"uKxI4T+HIaFpv8+rdV6eUgOrB2xeI1dSFFn/nnv5OoZJEIB+VmuKn3DCUcCZSFlQ" +
		"PSXSfBDiUGhwOw76WuSSsf1D4b/vLoJ10wIDAQAB"},
	"test-key-rsa-pss": {der: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr4tmm3r20Wd/PbqvP1s2" +
		"+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry53mm+" +
		"oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHq" +
		"gDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUAAN5W" +
		"Utzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4" +
		"aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oyc6XI" +
		"2wIDAQAB"},
	"test-key-ecc-p256": {der: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf" +
		"w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ=="},
	"test-key-ed25519": {der: "MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs="},
}

func TestSpecTestKeysRejected(t *testing.T) {
	for name, tk := range rfc9421PublicKeys {
		t.Run(name, func(t *testing.T) {
			der, err := base64.StdEncoding.DecodeString(tk.der)
			require.NoError(t, err)

			var pub any
			if tk.pkcs1 {
				pub, err = x509.ParsePKCS1PublicKey(der)
			} else {
				pub, err = x509.ParsePKIXPublicKey(der)
			}

			require.NoError(t, err)

			// alg set so that "RSA key without alg" cannot hide the test-key reason.
			jwk := jwkOf(t, pub)
			if _, ok := pub.(*rsa.PublicKey); ok {
				jwk["alg"] = "PS512"
			}

			key, _, err := ParseJWK(mustJSON(t, jwk))
			require.NoError(t, err)
			require.Equal(t, reasonSpecTestKey, key.Unsupported)
			require.ErrorIs(t, VerifySignature(key, "", nil, nil), ErrUnsupportedKey)
		})
	}
}
