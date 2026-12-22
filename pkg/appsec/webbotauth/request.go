package webbotauth

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/dunglas/httpsfv"
)

// RequestView is the request as the client sent it, rebuilt from what the bouncer forwards.
type RequestView struct {
	Method string
	// Authority is the Host the client sent, unnormalized.
	Authority string
	// RequestTarget is the raw origin-form target, path and query, never decoded.
	RequestTarget string
	Header        http.Header
	// Body is the body as received, before any decompression.
	Body         []byte
	BodyComplete bool
}

// Bouncers do not forward the scheme, and Web Bot Auth requires https.
const scheme = "https"

func requestComponent(r *RequestView, enc queryEncoder) componentResolver {
	return func(item httpsfv.Item) (string, error) {
		name, ok := item.Value.(string)
		if !ok {
			return "", fmt.Errorf("%w: component identifier is not a string", errComponent)
		}

		if name != strings.ToLower(name) {
			return "", fmt.Errorf("%w: component name is not lowercase", errComponent)
		}

		if strings.HasPrefix(name, "@") {
			return derivedValue(r, name, item.Params, enc)
		}

		return fieldValue(r.Header, r.Authority, name, item.Params)
	}
}

func derivedValue(r *RequestView, name string, params *httpsfv.Params, enc queryEncoder) (string, error) {
	for _, k := range params.Names() {
		if k != "name" || name != "@query-param" {
			return "", fmt.Errorf("%w: parameter %q", errComponent, k)
		}
	}

	path, query, hasQuery := strings.Cut(r.RequestTarget, "?")

	switch name {
	case "@method":
		return r.Method, nil
	case "@authority":
		return normalizeAuthority(r.Authority), nil
	case "@scheme":
		return scheme, nil
	case "@target-uri":
		return scheme + "://" + normalizeAuthority(r.Authority) + r.RequestTarget, nil
	case "@request-target":
		return r.RequestTarget, nil
	case "@path":
		if path == "" {
			return "/", nil
		}

		return path, nil
	case "@query":
		if !hasQuery {
			return "?", nil
		}

		return "?" + query, nil
	case "@query-param":
		return queryParamValue(query, params, enc)
	default:
		return "", fmt.Errorf("%w: unknown derived component", errComponent)
	}
}

func normalizeAuthority(authority string) string {
	a := strings.ToLower(authority)

	if host, port, err := net.SplitHostPort(a); err == nil && port == "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}

		return host
	}

	return a
}

func queryParamValue(query string, params *httpsfv.Params, enc queryEncoder) (string, error) {
	want, ok := param[string](params, "name")
	if !ok {
		return "", fmt.Errorf("%w: @query-param needs a string name", errComponent)
	}

	var (
		found string
		count int
	)

	for pair := range strings.SplitSeq(query, "&") {
		if pair == "" {
			continue
		}

		n, val, _ := strings.Cut(pair, "=")
		if enc(formDecode(n)) != want {
			continue
		}

		count++
		found = enc(formDecode(val))
	}

	switch count {
	case 0:
		return "", fmt.Errorf("%w: query parameter %q absent", errComponent, want)
	case 1:
		return found, nil
	default:
		return "", fmt.Errorf("%w: query parameter %q repeated", errComponent, want)
	}
}

// formDecode is WHATWG application/x-www-form-urlencoded parsing of one name or value:
// '+' is a space, and a malformed escape is kept as is.
func formDecode(s string) string {
	s = strings.ReplaceAll(s, "+", " ")

	var b strings.Builder

	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])

			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2

				continue
			}
		}

		b.WriteByte(s[i])
	}

	return b.String()
}

type queryEncoder func(string) string

// RFC 9421 §2.2.8 names WHATWG "percent-encode after encoding" but no character set.
// formEncode uses the form-urlencoded set, with spaces as %20 as the RFC's examples show;
// uriComponentEncode is what Cloudflare's signer does (encodeURIComponent, plus !'()*).
// They differ only on "~" and "*".
func formEncode(s string) string { return percentEncode(s, "*-._") }

func uriComponentEncode(s string) string { return percentEncode(s, "-._~") }

func percentEncode(s, keep string) string {
	const hex = "0123456789ABCDEF"

	var b strings.Builder

	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(keep, c) >= 0 {
			b.WriteByte(c)
			continue
		}

		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}

	return b.String()
}

// SignatureBase is exported for tests in other packages that sign requests.
func SignatureBase(r *RequestView, input string) ([]byte, error) {
	d, err := httpsfv.UnmarshalDictionary([]string{"sig=" + input})
	if err != nil {
		return nil, err
	}

	m, _ := d.Get("sig")

	il, ok := m.(httpsfv.InnerList)
	if !ok {
		return nil, fmt.Errorf("%w: not an inner list", errComponent)
	}

	return buildSignatureBase(il, requestComponent(r, formEncode))
}
