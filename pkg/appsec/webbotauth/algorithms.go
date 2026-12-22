package webbotauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
)

type Algorithm string

const (
	AlgEd25519         Algorithm = "ed25519"
	AlgRSAPSSSHA512    Algorithm = "rsa-pss-sha512"
	AlgRSAv15SHA256    Algorithm = "rsa-v1_5-sha256"
	AlgECDSAP256SHA256 Algorithm = "ecdsa-p256-sha256"
	AlgECDSAP384SHA384 Algorithm = "ecdsa-p384-sha384"
)

const (
	MinRSABits = 2048
	// Verify cost grows with the square of the size; legitimate keys stop well below.
	MaxRSABits = 8192
)

var (
	ErrUnsupportedKey       = errors.New("unsupported key")
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")
	ErrAlgorithmMismatch    = errors.New("algorithm does not match key")
	ErrInvalidSignature     = errors.New("invalid signature")
)

func (a Algorithm) supported() bool {
	switch a {
	case AlgEd25519, AlgRSAPSSSHA512, AlgRSAv15SHA256, AlgECDSAP256SHA256, AlgECDSAP384SHA384:
		return true
	}

	return false
}

// jwkAlgorithms maps a JWK "alg" to our algorithm. Directories may use either the JOSE
// name or the RFC 9421 one. JOSE RSA names that hash differently (RS512, PS256, …)
// are absent on purpose: RFC 9421 defines no such combination.
var jwkAlgorithms = map[string]Algorithm{
	"EdDSA":    AlgEd25519,
	crvEd25519: AlgEd25519, // RFC 9864 fully-specified name
	"PS512":    AlgRSAPSSSHA512,
	"RS256":    AlgRSAv15SHA256,
	"ES256":    AlgECDSAP256SHA256,
	"ES384":    AlgECDSAP384SHA384,

	string(AlgEd25519):         AlgEd25519,
	string(AlgRSAPSSSHA512):    AlgRSAPSSSHA512,
	string(AlgRSAv15SHA256):    AlgRSAv15SHA256,
	string(AlgECDSAP256SHA256): AlgECDSAP256SHA256,
	string(AlgECDSAP384SHA384): AlgECDSAP384SHA384,
}

// keyAlgorithm reconciles fromType, the algorithm the key type implies ("" for RSA),
// with the JWK alg. The alg can only confirm the type, except for RSA where the type
// alone allows two algorithms and guessing would let a signer pick the weaker one.
func keyAlgorithm(fromType Algorithm, jwkAlg string) (Algorithm, string) {
	if jwkAlg == "" {
		if fromType == "" {
			return "", "RSA key without alg"
		}

		return fromType, ""
	}

	alg, ok := jwkAlgorithms[jwkAlg]
	if !ok {
		return "", fmt.Sprintf("unsupported alg %q", jwkAlg)
	}

	if fromType == "" {
		if alg != AlgRSAPSSSHA512 && alg != AlgRSAv15SHA256 {
			return "", fmt.Sprintf("alg %q does not match key type RSA", jwkAlg)
		}

		return alg, ""
	}

	if alg != fromType {
		return "", fmt.Sprintf("alg %q does not match key (%s)", jwkAlg, fromType)
	}

	return alg, ""
}

// sigAlg is the alg signature parameter, "" when absent. ECDSA signatures are raw
// r||s (RFC 9421 §3.3.4-5), not DER.
func VerifySignature(key *Key, sigAlg string, base, sig []byte) error {
	if key.Unsupported != "" {
		return ErrUnsupportedKey
	}

	if sigAlg != "" {
		a := Algorithm(sigAlg)
		if !a.supported() {
			return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, sigAlg)
		}

		if a != key.Algorithm {
			return fmt.Errorf("%w: signature says %q, key is %q", ErrAlgorithmMismatch, sigAlg, key.Algorithm)
		}
	}

	var ok bool

	switch key.Algorithm {
	case AlgEd25519:
		ok = ed25519.Verify(key.pub.(ed25519.PublicKey), base, sig)
	case AlgRSAPSSSHA512:
		h := sha512.Sum512(base)
		// RFC 9421 §3.3.1: 64-byte salt, MGF1 with SHA-512.
		ok = rsa.VerifyPSS(key.pub.(*rsa.PublicKey), crypto.SHA512, h[:], sig,
			&rsa.PSSOptions{SaltLength: 64, Hash: crypto.SHA512}) == nil
	case AlgRSAv15SHA256:
		h := sha256.Sum256(base)
		ok = rsa.VerifyPKCS1v15(key.pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig) == nil
	case AlgECDSAP256SHA256:
		h := sha256.Sum256(base)
		ok = verifyECDSARaw(key.pub.(*ecdsa.PublicKey), h[:], sig, 32)
	default: // AlgECDSAP384SHA384
		h := sha512.Sum384(base)
		ok = verifyECDSARaw(key.pub.(*ecdsa.PublicKey), h[:], sig, 48)
	}

	if !ok {
		return ErrInvalidSignature
	}

	return nil
}

func verifyECDSARaw(pub *ecdsa.PublicKey, digest, sig []byte, size int) bool {
	if len(sig) != 2*size {
		return false
	}

	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])

	return ecdsa.Verify(pub, digest, r, s)
}
