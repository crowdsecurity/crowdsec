package webbotauth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/dunglas/httpsfv"
)

var (
	// errComponentUnsupported: a component we chose not to rebuild, not a fault of the signer.
	errComponentUnsupported = errors.New("component not supported")
	errComponent            = errors.New("invalid component")
)

// hopHeaders describe the bouncer-to-WAF request, not the client's: a signature
// covering them cannot be checked.
var hopHeaders = map[string]bool{
	"connection":        true,
	"content-length":    true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"te":                true,
	"trailer":           true,
	"transfer-encoding": true,
	"upgrade":           true,
}

// Fields we know to be Dictionaries, the only ones `sf` can re-serialize.
var dictionaryFields = map[string]bool{
	"accept-signature":    true,
	"content-digest":      true,
	"repr-digest":         true,
	"signature":           true,
	"signature-agent":     true,
	"signature-input":     true,
	"want-content-digest": true,
}

type componentResolver func(httpsfv.Item) (string, error)

func buildSignatureBase(covered httpsfv.InnerList, resolve componentResolver) ([]byte, error) {
	var b strings.Builder

	seen := make(map[string]bool, len(covered.Items))

	for _, item := range covered.Items {
		id, err := httpsfv.Marshal(item)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errComponent, err)
		}

		if seen[id] {
			return nil, fmt.Errorf("%w: %s covered twice", errComponent, id)
		}

		seen[id] = true

		value, err := resolve(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}

		b.WriteString(id)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteByte('\n')
	}

	params, err := httpsfv.Marshal(covered)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errComponent, err)
	}

	b.WriteString(`"@signature-params": `)
	b.WriteString(params)

	base := b.String()
	for i := range len(base) {
		if base[i] >= 0x80 {
			return nil, fmt.Errorf("%w: non-ASCII byte in signature base", errComponent)
		}
	}

	return []byte(base), nil
}

func fieldValue(h http.Header, authority, name string, params *httpsfv.Params) (string, error) {
	var sf, bs bool

	key := ""

	for _, p := range params.Names() {
		switch p {
		case "sf":
			sf = true
		case "bs":
			bs = true
		case "key":
			k, ok := param[string](params, "key")
			if !ok {
				return "", fmt.Errorf("%w: key is not a string", errComponent)
			}

			key = k
		case "tr":
			return "", fmt.Errorf("%w: trailers are not forwarded", errComponentUnsupported)
		default:
			return "", fmt.Errorf("%w: parameter %q", errComponent, p)
		}
	}

	if bs && (sf || key != "") {
		return "", fmt.Errorf("%w: bs with sf or key", errComponent)
	}

	if hopHeaders[name] {
		return "", fmt.Errorf("%w: %s describes the bouncer hop", errComponentUnsupported, name)
	}

	var lines []string

	if name == "host" {
		// net/http moves Host out of the header map; the client's value is the forwarded authority.
		if authority != "" {
			lines = []string{strings.TrimSpace(authority)}
		}
	} else {
		for _, l := range h.Values(name) {
			lines = append(lines, strings.TrimSpace(l))
		}
	}

	if len(lines) == 0 {
		return "", fmt.Errorf("%w: field %q absent", errComponent, name)
	}

	if bs {
		for i, l := range lines {
			lines[i] = ":" + base64.StdEncoding.EncodeToString([]byte(l)) + ":"
		}
	}

	value := strings.Join(lines, ", ")
	if bs || !sf && key == "" {
		return value, nil
	}

	if key == "" && !dictionaryFields[name] {
		return "", fmt.Errorf("%w: structured type of %s unknown", errComponentUnsupported, name)
	}

	dict, err := httpsfv.UnmarshalDictionary([]string{value})
	if err != nil {
		return "", fmt.Errorf("%w: %s is not a dictionary: %w", errComponent, name, err)
	}

	var s string

	if key != "" {
		m, ok := dict.Get(key)
		if !ok {
			return "", fmt.Errorf("%w: %s has no member %q", errComponent, name, key)
		}

		s, err = httpsfv.Marshal(m)
	} else {
		s, err = httpsfv.Marshal(dict)
	}

	if err != nil {
		return "", fmt.Errorf("%w: %w", errComponent, err)
	}

	return s, nil
}

func covers(il httpsfv.InnerList, names ...string) bool {
	for _, it := range il.Items {
		if name, ok := it.Value.(string); ok && slices.Contains(names, name) {
			return true
		}
	}

	return false
}

func param[T any](ps *httpsfv.Params, key string) (T, bool) {
	v, _ := ps.Get(key)
	t, ok := v.(T)

	return t, ok
}
