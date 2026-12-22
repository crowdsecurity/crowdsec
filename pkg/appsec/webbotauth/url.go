// Package webbotauth implements Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol)
// verification: key directories, JWKs and HTTP Message Signatures (RFC 9421).
package webbotauth

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// NormalizeURL returns the identity of a key directory URL.
// Keys are indexed by it, so two spellings of one directory must give the same string.
func NormalizeURL(raw string) (string, error) {
	// url.Parse reports an empty fragment ("…#") as no fragment at all.
	if strings.Contains(raw, "#") {
		return "", errors.New("directory URL must not have a fragment")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid directory URL: %w", err)
	}

	if u.Scheme != "https" {
		return "", fmt.Errorf("directory URL must use https, not %q", u.Scheme)
	}

	if u.User != nil {
		return "", errors.New("directory URL must not have userinfo")
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("directory URL has no host")
	}

	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	if port := u.Port(); port != "" && port != "443" {
		host += ":" + port
	}

	// Decoded, cleaned and re-encoded one way, so every spelling of a path agrees. This also
	// merges a%2Fb with a/b and drops a trailing slash: harmless, as the key must still verify.
	p := (&url.URL{Path: path.Clean("/" + u.Path)}).EscapedPath()

	// The query is not part of the identity: a signer naming the directory with a
	// cache-buster or tracking parameter still refers to the same key set.
	return "https://" + host + p, nil
}
