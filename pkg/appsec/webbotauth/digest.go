package webbotauth

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"net/http"

	"github.com/dunglas/httpsfv"
)

var (
	errDigestMismatch  = errors.New("content-digest does not match the body")
	errDigestMalformed = errors.New("malformed content-digest")
)

// checkDigest reports false, nil when no listed algorithm is one we support.
func checkDigest(h http.Header, body []byte) (bool, error) {
	digests, err := httpsfv.UnmarshalDictionary(h.Values("Content-Digest"))
	if err != nil {
		return false, errDigestMalformed
	}

	bound := false

	for _, alg := range digests.Names() {
		got, ok := digestOf(alg, body)
		if !ok {
			continue
		}

		m, _ := digests.Get(alg)
		item, _ := m.(httpsfv.Item)

		want, ok := item.Value.([]byte)
		if !ok {
			return false, errDigestMalformed
		}

		if !bytes.Equal(got, want) {
			return false, errDigestMismatch
		}

		bound = true
	}

	return bound, nil
}

func digestOf(alg string, body []byte) ([]byte, bool) {
	switch alg {
	case "sha-256":
		sum := sha256.Sum256(body)
		return sum[:], true
	case "sha-512":
		sum := sha512.Sum512(body)
		return sum[:], true
	default:
		return nil, false
	}
}
