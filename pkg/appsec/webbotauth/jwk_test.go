package webbotauth

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// RFC 7638 §3.1 example key.
const rfc7638N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"

func TestThumbprintVectors(t *testing.T) {
	tests := []struct {
		name string
		jwk  string
		want string
	}{
		{
			name: "RFC 7638 RSA",
			jwk:  `{"kty":"RSA","n":"` + rfc7638N + `","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`,
			want: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
		},
		{
			name: "RFC 7638 RSA, members reordered with whitespace and extras",
			jwk:  `{ "kid":"x", "e":"AQAB", "alg":"RS256", "use":"sig", "n":"` + rfc7638N + `", "kty":"RSA" }`,
			want: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
		},
		{
			name: "RFC 8037 A.3 Ed25519",
			jwk:  `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`,
			want: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
		},
		{
			// Member names are case-sensitive (RFC 7517 §4): KTY is an unknown member.
			name: "RFC 8037 A.3 Ed25519 with KTY",
			jwk:  `{"kty":"OKP","KTY":"EC","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`,
			want: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, _, err := ParseJWK([]byte(tc.jwk))
			require.NoError(t, err)
			require.Equal(t, tc.want, key.Thumbprint)
			require.Empty(t, key.Unsupported)
			require.NotEmpty(t, key.Algorithm)
		})
	}
}

func TestParseJWKSupported(t *testing.T) {
	genKeys(t)

	tests := []struct {
		name  string
		jwk   map[string]any
		extra map[string]any
		want  Algorithm
	}{
		{name: "Ed25519 no alg", jwk: jwkOf(t, genEd.Public()), want: AlgEd25519},
		{name: "Ed25519 alg EdDSA", jwk: jwkOf(t, genEd.Public()), extra: map[string]any{"alg": "EdDSA"}, want: AlgEd25519},
		{name: "Ed25519 alg ed25519", jwk: jwkOf(t, genEd.Public()), extra: map[string]any{"alg": "ed25519"}, want: AlgEd25519},
		{name: "P-256", jwk: jwkOf(t, genP256.Public()), want: AlgECDSAP256SHA256},
		{name: "P-384 alg ES384", jwk: jwkOf(t, genP384.Public()), extra: map[string]any{"alg": "ES384"}, want: AlgECDSAP384SHA384},
		{name: "RSA PS512", jwk: jwkOf(t, genRSA.Public()), extra: map[string]any{"alg": "PS512"}, want: AlgRSAPSSSHA512},
		{name: "RSA rsa-v1_5-sha256", jwk: jwkOf(t, genRSA.Public()), extra: map[string]any{"alg": "rsa-v1_5-sha256"}, want: AlgRSAv15SHA256},
		{name: "use sig", jwk: jwkOf(t, genEd.Public()), extra: map[string]any{"use": "sig"}, want: AlgEd25519},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			maps.Copy(tc.jwk, tc.extra)

			key, warnings, err := ParseJWK(mustJSON(t, tc.jwk))
			require.NoError(t, err)
			require.Empty(t, warnings)
			require.Empty(t, key.Unsupported)
			require.Equal(t, tc.want, key.Algorithm)
			require.NotEmpty(t, key.Thumbprint)
		})
	}
}

func TestParseJWKRejected(t *testing.T) {
	genKeys(t)

	edX := jwkOf(t, genEd.Public())["x"].(string)

	tests := []struct {
		name    string
		jwk     string
		wantErr string
	}{
		{name: "not an object", jwk: `[]`, wantErr: "not a JSON object"},
		{name: "no kty", jwk: `{"crv":"Ed25519","x":"` + edX + `"}`, wantErr: "missing json web key type"},
		{name: "use enc", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","use":"enc"}`, wantErr: "use"},
		{name: "use empty", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","use":""}`, wantErr: "use"},
		{name: "missing x", jwk: `{"kty":"OKP","crv":"Ed25519"}`, wantErr: "missing x"},
		{name: "EC point off curve", jwk: `{"kty":"EC","crv":"P-256","x":"` + b64(make([]byte, 32)) + `","y":"` + b64(append(make([]byte, 31), 1)) + `"}`, wantErr: "not on declared curve"},
		{name: "nbf not integer", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","nbf":"soon"}`, wantErr: "nbf"},
		{name: "exp beyond milliseconds", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","exp":1776816000000000}`, wantErr: "not a Unix time, even in milliseconds"},
		{name: "exp fractional", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","exp":1.5}`, wantErr: "exp"},
		// Last-wins elsewhere would read this as OKP, and another parser might read EC.
		{name: "duplicate member", jwk: `{"kty":"EC","kty":"OKP","crv":"Ed25519","x":"` + edX + `"}`, wantErr: "duplicate key"},
		{name: "kid not a string", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","kid":1}`, wantErr: "cannot unmarshal number"},
		{name: "private Ed25519", jwk: `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","d":"` + edX + `"}`, wantErr: "private or symmetric"},
		{name: "symmetric", jwk: `{"kty":"oct","k":"AAAA"}`, wantErr: "private or symmetric"},
		// Cloudflare research publishes this shape; the pub value is shortened.
		{name: "AKP ML-DSA-44", jwk: `{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA","kid":"mldsa","nbf":1745280000000}`, wantErr: "unsupported key type"},
		{name: "X25519", jwk: `{"kty":"OKP","crv":"X25519","x":"` + edX + `"}`, wantErr: "unsupported key type"},
		{name: "P-521", jwk: string(mustJSON(t, jwkOf(t, genP521.Public()))), wantErr: `unsupported EC curve "P-521"`},
		// These made go-jose's Thumbprint panic.
		{name: "RSA e empty", jwk: `{"kty":"RSA","n":"` + rfc7638N + `","e":""}`, wantErr: "invalid RSA exponent 0"},
		{name: "RSA e zero", jwk: `{"kty":"RSA","n":"` + rfc7638N + `","e":"AA"}`, wantErr: "invalid RSA exponent 0"},
		{name: "RSA e zero, two bytes", jwk: `{"kty":"RSA","n":"` + rfc7638N + `","e":"AAAA"}`, wantErr: "invalid RSA exponent 0"},
		{name: "RSA e even", jwk: `{"kty":"RSA","n":"` + rfc7638N + `","e":"AQAA"}`, wantErr: "invalid RSA exponent 65536"},
	}

	// RSA private members (RFC 7518 §6.3.2), listed here rather than read from the code
	// so that dropping one there fails.
	for _, member := range []string{"p", "q", "dp", "dq", "qi", "oth"} {
		tests = append(tests, struct {
			name    string
			jwk     string
			wantErr string
		}{
			name:    "private member " + member,
			jwk:     `{"kty":"RSA","alg":"PS512","e":"AQAB","n":"` + rfc7638N + `","` + member + `":"AAAA"}`,
			wantErr: "private member",
		})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, _, err := ParseJWK([]byte(tc.jwk))
			require.ErrorContains(t, err, tc.wantErr)
			require.Nil(t, key)
		})
	}
}

func TestParseJWKUnsupported(t *testing.T) {
	genKeys(t)

	tests := []struct {
		name       string
		jwk        map[string]any
		extra      map[string]any
		wantReason string
	}{
		{name: "RSA without alg", jwk: jwkOf(t, genRSA.Public()), wantReason: "RSA key without alg"},
		{name: "RSA 1024", jwk: jwkOf(t, genRSA1024.Public()), extra: map[string]any{"alg": "PS512"}, wantReason: "1024 bits"},
		// 1368 base64url "_" decode to 1026 bytes of 0xff.
		{name: "RSA 8208", jwk: map[string]any{"kty": "RSA", "n": strings.Repeat("_", 1368), "e": "AQAB"}, extra: map[string]any{"alg": "PS512"}, wantReason: "8208 bits"},
		{name: "RSA alg RS512", jwk: jwkOf(t, genRSA.Public()), extra: map[string]any{"alg": "RS512"}, wantReason: "unsupported alg"},
		{name: "RSA alg ES256", jwk: jwkOf(t, genRSA.Public()), extra: map[string]any{"alg": "ES256"}, wantReason: "does not match"},
		{name: "Ed25519 alg ES256", jwk: jwkOf(t, genEd.Public()), extra: map[string]any{"alg": "ES256"}, wantReason: "does not match"},
		{name: "P-256 alg ES384", jwk: jwkOf(t, genP256.Public()), extra: map[string]any{"alg": "ES384"}, wantReason: "does not match"},
		{name: "Ed25519 alg HS256", jwk: jwkOf(t, genEd.Public()), extra: map[string]any{"alg": "HS256"}, wantReason: "unsupported alg"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			maps.Copy(tc.jwk, tc.extra)

			key, warnings, err := ParseJWK(mustJSON(t, tc.jwk))
			require.NoError(t, err)
			require.Contains(t, key.Unsupported, tc.wantReason)
			require.Contains(t, warnings, key.Unsupported)
			require.ErrorIs(t, VerifySignature(key, "", nil, nil), ErrUnsupportedKey)
			require.NotEmpty(t, key.Thumbprint)
		})
	}
}

func TestParseJWKTimestampsAndAlias(t *testing.T) {
	genKeys(t)

	tests := []struct {
		name        string
		extra       map[string]any
		wantNbf     *int64
		wantExp     *int64
		wantWarning string
		wantAlias   bool
	}{
		{name: "no nbf/exp"},
		{name: "seconds", extra: map[string]any{"nbf": 1745280000, "exp": 1776816000}, wantNbf: ptr(1745280000), wantExp: ptr(1776816000)},
		{name: "nbf in milliseconds", extra: map[string]any{"nbf": 1745280000000}, wantNbf: ptr(1745280000), wantWarning: "nbf=1745280000000 read as milliseconds"},
		{name: "nbf in milliseconds rounds up", extra: map[string]any{"nbf": 1745280000001}, wantNbf: ptr(1745280001), wantWarning: "read as milliseconds"},
		{name: "exp in milliseconds rounds down", extra: map[string]any{"exp": 1776816000999}, wantExp: ptr(1776816000), wantWarning: "read as milliseconds"},
		{name: "negative", extra: map[string]any{"exp": -1}, wantExp: ptr(-1), wantWarning: "exp=-1"},
		{name: "nbf after exp", extra: map[string]any{"nbf": 1776816000, "exp": 1745280000}, wantNbf: ptr(1776816000), wantExp: ptr(1745280000), wantWarning: "nbf is after exp"},
		{name: "kid label", extra: map[string]any{"kid": "key-1"}, wantWarning: `kid "key-1" is not the JWK thumbprint`, wantAlias: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			jwk := jwkOf(t, genEd.Public())
			maps.Copy(jwk, tc.extra)

			key, warnings, err := ParseJWK(mustJSON(t, jwk))
			require.NoError(t, err)
			require.Empty(t, key.Unsupported)
			require.Equal(t, tc.wantNbf, key.NotBefore)
			require.Equal(t, tc.wantExp, key.Expires)
			require.Equal(t, tc.wantAlias, key.KidIsAlias())

			if tc.wantWarning == "" {
				require.Empty(t, warnings)
				return
			}

			require.Len(t, warnings, 1)
			require.Contains(t, warnings[0], tc.wantWarning)
		})
	}

	t.Run("kid equal to thumbprint is not an alias", func(t *testing.T) {
		jwk := jwkOf(t, genEd.Public())
		key, _, err := ParseJWK(mustJSON(t, jwk))
		require.NoError(t, err)

		jwk["kid"] = key.Thumbprint
		key, warnings, err := ParseJWK(mustJSON(t, jwk))
		require.NoError(t, err)
		require.False(t, key.KidIsAlias())
		require.Empty(t, warnings)
	})
}

func ptr(v int64) *int64 { return new(v) }

func TestParseJWKS(t *testing.T) {
	genKeys(t)

	good := jwkOf(t, genEd.Public())
	goodTP := func() string {
		k, _, err := ParseJWK(mustJSON(t, good))
		require.NoError(t, err)

		return k.Thumbprint
	}()

	private := jwkOf(t, genP256.Public())
	d, err := genP256.Bytes()
	require.NoError(t, err)

	private["d"] = b64(d)

	tests := []struct {
		name         string
		doc          string
		wantErr      string
		wantKeys     int
		wantUsable   int
		wantWarnings []string
	}{
		{name: "invalid JSON", doc: `{`, wantErr: "invalid JWKS"},
		{name: "no keys member", doc: `{"foo":[]}`, wantErr: "no \"keys\""},
		{name: "keys not an array", doc: `{"keys":{}}`, wantErr: "invalid JWKS"},
		{name: "empty set", doc: `{"keys":[]}`},
		{name: "one good key", doc: `{"keys":[` + string(mustJSON(t, good)) + `]}`, wantKeys: 1, wantUsable: 1},
		{
			name:         "private key dropped, others kept",
			doc:          `{"keys":[` + string(mustJSON(t, private)) + `,` + string(mustJSON(t, good)) + `]}`,
			wantKeys:     1,
			wantUsable:   1,
			wantWarnings: []string{"key 0 rejected: private or symmetric key"},
		},
		{
			name:         "non-object entry dropped",
			doc:          `{"keys":["x",` + string(mustJSON(t, good)) + `]}`,
			wantKeys:     1,
			wantUsable:   1,
			wantWarnings: []string{"key 0 rejected: not a JSON object"},
		},
		{
			name:         "duplicate thumbprint",
			doc:          `{"keys":[` + string(mustJSON(t, good)) + `,` + string(mustJSON(t, good)) + `]}`,
			wantKeys:     1,
			wantUsable:   1,
			wantWarnings: []string{"key 1: duplicate of thumbprint " + goodTP},
		},
		{
			// Shape of the Cloudflare research directory: spec test key plus ML-DSA-44 with nbf in ms.
			name: "unsupported keys do not fail the set",
			doc: `{"keys":[
				{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","kid":"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"},
				{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA","kid":"mldsa","nbf":1745280000000},
				` + string(mustJSON(t, good)) + `]}`,
			wantKeys:   2,
			wantUsable: 1,
			wantWarnings: []string{
				"key 0: " + reasonSpecTestKey,
				`key 1 rejected: kty "AKP": go-jose/go-jose: unsupported key type`,
			},
		},
		{
			// Unknown key types are dropped after parsing, so they must count toward the cap too.
			name:    "too many keys, even of unknown type",
			doc:     `{"keys":[` + strings.Repeat(`{"kty":"AKP"},`, MaxDirectoryKeys) + `{"kty":"AKP"}]}`,
			wantErr: "more than",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keys, warnings, err := ParseJWKS([]byte(tc.doc))
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Len(t, keys, tc.wantKeys)

			usable := 0

			for _, k := range keys {
				if k.Unsupported == "" {
					usable++
				}
			}

			require.Equal(t, tc.wantUsable, usable)
			require.Len(t, warnings, len(tc.wantWarnings), "%q", warnings)

			for i, w := range tc.wantWarnings {
				require.Contains(t, warnings[i], w)
			}
		})
	}
}
