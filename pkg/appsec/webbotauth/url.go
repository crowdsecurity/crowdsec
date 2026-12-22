// Package webbotauth implements Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol)
// verification: key directories, JWKs and HTTP Message Signatures (RFC 9421).
package webbotauth

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// NormalizeURL returns the identity of a key directory URL, normalized per RFC 3986 §6.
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

	path := removeDotSegments(normalizePercentEncoding(u.EscapedPath()))
	if path == "" {
		path = "/"
	}

	// The query is not part of the identity: a signer naming the directory with a
	// cache-buster or tracking parameter still refers to the same key set.
	return "https://" + host + path, nil
}

func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}

	return 0, false
}

// RFC 3986 §6.2.2.1-2; runs before dot removal so "%2E%2E" counts as "..".
func normalizePercentEncoding(s string) string {
	var b strings.Builder

	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}

		// url.Parse has already rejected malformed escapes.
		hi, _ := unhex(s[i+1])
		lo, _ := unhex(s[i+2])

		if c := hi<<4 | lo; isUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteString(strings.ToUpper(s[i : i+3]))
		}

		i += 2
	}

	return b.String()
}

// removeDotSegments is RFC 3986 §5.2.4 for an absolute path. path.Clean is not
// equivalent: it also merges "//" and drops the trailing slash, which changes the resource.
func removeDotSegments(in string) string {
	var out []string

	for in != "" {
		switch {
		case strings.HasPrefix(in, "/./"):
			in = in[2:]
		case in == "/.":
			in = "/"
		case strings.HasPrefix(in, "/../"):
			in = in[3:]

			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case in == "/..":
			in = "/"

			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			next := strings.IndexByte(in[1:], '/')
			if next < 0 {
				out = append(out, in)
				in = ""
			} else {
				out = append(out, in[:next+1])
				in = in[next+1:]
			}
		}
	}

	return strings.Join(out, "")
}
