package webbotauth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
)

type Key struct {
	// Kid as published. When it differs from Thumbprint it is only a lookup alias.
	Kid string
	// Thumbprint is the RFC 7638 JWK thumbprint, base64url without padding.
	Thumbprint string
	Algorithm  Algorithm
	NotBefore  *int64
	Expires    *int64
	// Unsupported says why the key cannot verify anything.
	Unsupported string
	Raw         json.RawMessage

	pub crypto.PublicKey
}

func (k *Key) KidIsAlias() bool {
	return k.Kid != "" && k.Kid != k.Thumbprint
}

// The JWK curve name (RFC 8037); tls.Ed25519 only happens to print the same.
const crvEd25519 = "Ed25519" //nolint:usestdlibvars // not a TLS signature scheme

// No real Unix time in seconds is beyond this (year 2286), and every one in milliseconds after
// April 1970 is, so the two never overlap.
const maxPlausibleUnixSeconds = 10_000_000_000

// ParseJWKS parses a JWK Set (RFC 7517 §5). It fails only when the set itself is
// malformed; a bad key is dropped or marked unsupported, with a warning.
func ParseJWKS(data []byte) (keys []*Key, warnings []string, err error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}

	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("invalid JWKS: %w", err)
	}

	if doc.Keys == nil {
		return nil, nil, errors.New(`invalid JWKS: no "keys" array`)
	}

	// Counted before parsing: keys of unknown type are dropped below but still cost work.
	if len(doc.Keys) > MaxDirectoryKeys {
		return nil, nil, fmt.Errorf("directory has %d keys, more than %d", len(doc.Keys), MaxDirectoryKeys)
	}

	seen := map[string]bool{}

	for i, raw := range doc.Keys {
		key, keyWarnings, err := ParseJWK(raw)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("key %d rejected: %s", i, err))
			continue
		}

		for _, w := range keyWarnings {
			warnings = append(warnings, fmt.Sprintf("key %d: %s", i, w))
		}

		if seen[key.Thumbprint] {
			warnings = append(warnings, fmt.Sprintf("key %d: duplicate of thumbprint %s, ignored", i, key.Thumbprint))
			continue
		}

		seen[key.Thumbprint] = true

		keys = append(keys, key)
	}

	return keys, warnings, nil
}

// ParseJWK parses one public JWK. An error means the key must be dropped, including
// any key type or curve we cannot verify with; a key that is well-formed but against
// policy is returned with Unsupported set.
//
// go-jose decodes leniently (non-canonical base64url, Ed25519 x resized, RSA e
// truncated). That fails closed: keyid is the thumbprint of the decoded key, so one
// that does not round-trip never matches, and crypto/rsa refuses bad exponents.
func ParseJWK(raw []byte) (*Key, []string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("not a JSON object: %w", err)
	}

	// A directory leaking private material is the bot's problem, not ours, but refusing it is
	// cheap and tells the admin. go-jose ignores these RSA members without d, yet p, q or dp
	// alone factors n, so they are checked here.
	for _, name := range []string{"p", "q", "dp", "dq", "qi", "oth"} {
		if _, ok := m[name]; ok {
			return nil, nil, fmt.Errorf("carries private member %q", name)
		}
	}

	var jk jose.JSONWebKey
	if err := jk.UnmarshalJSON(raw); err != nil {
		return nil, nil, fmt.Errorf("kty %s: %w", m["kty"], err)
	}

	key := &Key{Kid: jk.KeyID, Raw: json.RawMessage(bytes.Clone(raw)), pub: jk.Key}

	switch pub := jk.Key.(type) {
	case ed25519.PublicKey:
		key.Algorithm = AlgEd25519
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			key.Algorithm = AlgECDSAP256SHA256
		case elliptic.P384():
			key.Algorithm = AlgECDSAP384SHA384
		default:
			return nil, nil, fmt.Errorf("unsupported EC curve %q", pub.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		// go-jose's Thumbprint panics on an exponent of 0, and crypto/rsa refuses these anyway.
		if pub.E < 3 || pub.E%2 == 0 {
			return nil, nil, fmt.Errorf("invalid RSA exponent %d", pub.E)
		}

		switch bits := pub.N.BitLen(); {
		case bits < MinRSABits:
			key.Unsupported = fmt.Sprintf("RSA key of %d bits, minimum is %d", bits, MinRSABits)
		case bits > MaxRSABits:
			key.Unsupported = fmt.Sprintf("RSA key of %d bits, maximum is %d", bits, MaxRSABits)
		}
	default:
		// Whoever reads the directory could sign as the bot.
		return nil, nil, errors.New("private or symmetric key")
	}

	if _, present := m["use"]; present && jk.Use != "sig" {
		return nil, nil, fmt.Errorf("use is %q, not \"sig\"", jk.Use)
	}

	warnings, err := key.parseTimestamps(m)
	if err != nil {
		return nil, nil, err
	}

	tp, err := jk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, nil, err
	}

	key.Thumbprint = base64.RawURLEncoding.EncodeToString(tp)

	if key.Unsupported == "" {
		key.Algorithm, key.Unsupported = keyAlgorithm(key.Algorithm, jk.Algorithm)
	}

	// Takes precedence over any other reason: it is the one an operator must act on.
	if _, ok := specTestKeys[key.Thumbprint]; ok {
		key.Unsupported = reasonSpecTestKey
	}

	if key.Unsupported != "" {
		warnings = append(warnings, key.Unsupported)
	}

	if key.KidIsAlias() {
		warnings = append(warnings, fmt.Sprintf("kid %q is not the JWK thumbprint, kept as an alias", key.Kid))
	}

	return key, warnings, nil
}

func (k *Key) parseTimestamps(m map[string]json.RawMessage) ([]string, error) {
	var warnings []string

	for _, ts := range []struct {
		name string
		dst  **int64
	}{{"nbf", &k.NotBefore}, {"exp", &k.Expires}} {
		v, ok := m[ts.name]
		if !ok {
			continue
		}

		var n int64
		// An unreadable exp must not silently become "never expires".
		if err := json.Unmarshal(v, &n); err != nil {
			return nil, fmt.Errorf("%s is not an integer: %s", ts.name, v)
		}

		switch {
		case n > maxPlausibleUnixSeconds:
			ms := n
			// Rounded so the key is never valid for longer than published: nbf up, exp down.
			n = ms / 1000
			if ts.name == "nbf" && ms%1000 != 0 {
				n++
			}

			if n > maxPlausibleUnixSeconds {
				return nil, fmt.Errorf("%s=%d is not a Unix time, even in milliseconds", ts.name, ms)
			}

			warnings = append(warnings, fmt.Sprintf("%s=%d read as milliseconds", ts.name, ms))
		case n < 0:
			warnings = append(warnings, fmt.Sprintf("%s=%d is before 1970", ts.name, n))
		}

		*ts.dst = &n
	}

	if k.NotBefore != nil && k.Expires != nil && *k.NotBefore > *k.Expires {
		warnings = append(warnings, "nbf is after exp")
	}

	return warnings, nil
}
