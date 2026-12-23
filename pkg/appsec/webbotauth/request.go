package webbotauth

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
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

		name, err := url.QueryUnescape(n)
		if err != nil || enc(name) != want {
			continue
		}

		v, err := url.QueryUnescape(val)
		if err != nil {
			return "", fmt.Errorf("%w: query parameter %q is not percent-encoded correctly", errComponent, want)
		}

		count++
		found = enc(v)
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

type queryEncoder func(string) string

// RFC 9421 §2.2.8 names WHATWG "percent-encode after encoding" but no character set.
// formEncode uses the form-urlencoded set, with spaces as %20 as the RFC's examples show;
// uriComponentEncode is what Cloudflare's signer does (encodeURIComponent, plus !'()*).
// They differ only on "~" and "*".
func formEncode(s string) string { return formSet.Replace(uriComponentEncode(s)) }

var formSet = strings.NewReplacer("~", "%7E", "%2A", "*")

func uriComponentEncode(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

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
