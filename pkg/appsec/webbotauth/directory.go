package webbotauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dunglas/httpsfv"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient/useragent"
)

const WellKnownPath = "/.well-known/http-message-signatures-directory"

const (
	DirectoryMediaType = "application/http-message-signatures-directory+json"

	// Our caps for the draft's §6.7 concern: directories are small, and a hostile one must stay cheap.
	MaxDirectorySize = 256 << 10
	MaxDirectoryKeys = 64
	FetchTimeout     = 10 * time.Second

	MinRefresh     = 5 * time.Minute
	MaxRefresh     = 24 * time.Hour
	DefaultRefresh = time.Hour

	directoryTag   = "http-message-signatures-directory"
	proofClockSkew = 60 * time.Second
)

type Directory struct {
	Keys        []*Key
	Warnings    []string
	Signed      map[string]bool
	MaxAge      time.Duration
	ETag        string
	NotModified bool
}

// dirURL must come from NormalizeURL: the proof's @authority is taken from it as is.
func Fetch(ctx context.Context, c *http.Client, dirURL, etag string, now time.Time) (*Directory, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("directory URL: %w", err)
	}

	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("directory URL must be https: %q", dirURL)
	}

	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	req.Header.Set("Accept", DirectoryMediaType)
	req.Header.Set("User-Agent", useragent.Default())

	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching directory: %w", err)
	}
	defer resp.Body.Close()

	maxAge := cacheMaxAge(resp.Header)

	switch {
	case resp.StatusCode == http.StatusNotModified:
		return &Directory{NotModified: true, ETag: etag, MaxAge: maxAge}, nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// §5.5: never followed; the target is shown so the admin can register it.
		return nil, fmt.Errorf("directory answered %d, redirecting to %q: redirects are not followed, register that URL if it is the one bots send",
			resp.StatusCode, resp.Header.Get("Location"))
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("directory answered %d", resp.StatusCode)
	}

	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != DirectoryMediaType {
		return nil, fmt.Errorf("directory media type is %q, expected %s", resp.Header.Get("Content-Type"), DirectoryMediaType)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxDirectorySize+1))
	if err != nil {
		return nil, fmt.Errorf("reading directory: %w", err)
	}

	if len(body) > MaxDirectorySize {
		return nil, fmt.Errorf("directory is larger than %d bytes", MaxDirectorySize)
	}

	keys, warnings, err := ParseJWKS(body)
	if err != nil {
		return nil, err
	}

	dir := &Directory{
		Keys:     keys,
		Warnings: warnings,
		Signed:   map[string]bool{},
		MaxAge:   maxAge,
		ETag:     resp.Header.Get("ETag"),
	}

	dir.checkProofs(resp, req.URL, body, now)

	return dir, nil
}

// cacheMaxAge reads Cache-Control, clamped so that no-store does not mean a
// fetch per request and a year-long max-age does not pin a revoked key.
func cacheMaxAge(h http.Header) time.Duration {
	age := DefaultRefresh

	for _, cc := range h.Values("Cache-Control") {
		for d := range strings.SplitSeq(cc, ",") {
			d = strings.ToLower(strings.TrimSpace(d))

			switch {
			case d == "no-store" || d == "no-cache":
				age = 0
			case strings.HasPrefix(d, "max-age="):
				if s, err := strconv.Atoi(strings.TrimPrefix(d, "max-age=")); err == nil && s >= 0 {
					age = time.Duration(s) * time.Second
				}
			}
		}
	}

	return min(max(age, MinRefresh), MaxRefresh)
}

// checkProofs marks the keys a valid Appendix B response signature covers. A bad
// or partial proof only warns: we resolved the directory ourselves, so its keys
// are usable either way.
func (d *Directory) checkProofs(resp *http.Response, u *url.URL, body []byte, now time.Time) {
	inputs, err := httpsfv.UnmarshalDictionary(resp.Header.Values("Signature-Input"))
	if err != nil {
		d.Warnings = append(d.Warnings, "directory signature: malformed Signature-Input header")
		return
	}

	sigs, err := httpsfv.UnmarshalDictionary(resp.Header.Values("Signature"))
	if err != nil {
		d.Warnings = append(d.Warnings, "directory signature: malformed Signature header")
		return
	}

	byThumbprint := make(map[string]*Key, len(d.Keys))
	for _, k := range d.Keys {
		byThumbprint[k.Thumbprint] = k
	}

	for _, label := range inputs.Names() {
		m, _ := inputs.Get(label)

		il, ok := m.(httpsfv.InnerList)
		if !ok {
			continue
		}

		if tag, _ := il.Params.Get("tag"); tag != directoryTag {
			continue
		}

		if err := d.checkProof(resp, u, body, now, il, sigs, label, byThumbprint); err != nil {
			d.Warnings = append(d.Warnings, fmt.Sprintf("directory signature %s not used as proof: %s", label, err))
		}
	}
}

func (d *Directory) checkProof(resp *http.Response, u *url.URL, body []byte, now time.Time, il httpsfv.InnerList, sigs *httpsfv.Dictionary, label string, keys map[string]*Key) error {
	keyid, _ := param[string](il.Params, "keyid")

	key, ok := keys[keyid]
	if !ok {
		return errors.New("keyid is not a key of this directory")
	}

	created, ok := param[int64](il.Params, "created")
	if !ok || time.Unix(created, 0).After(now.Add(proofClockSkew)) {
		return errors.New("created is missing or in the future")
	}

	if exp, hasExp := param[int64](il.Params, "expires"); hasExp && now.Unix() > exp {
		return errors.New("expired")
	}

	authorityReq := false

	for _, it := range il.Items {
		if it.Value == "@authority" {
			_, authorityReq = it.Params.Get("req")
		}
	}

	if !authorityReq || !covers(il, "content-digest") {
		return errors.New(`does not cover "@authority";req and content-digest`)
	}

	if bound, err := checkDigest(resp.Header, body); err != nil || !bound {
		return errors.New("content-digest does not match the body")
	}

	base, err := buildSignatureBase(il, responseComponent(resp, u))
	if err != nil {
		return err
	}

	m, _ := sigs.Get(label)
	item, _ := m.(httpsfv.Item)

	sig, ok := item.Value.([]byte)
	if !ok {
		return errors.New("no matching Signature member")
	}

	alg, _ := param[string](il.Params, "alg")
	if err := VerifySignature(key, alg, base, sig); err != nil {
		return err
	}

	d.Signed[key.Thumbprint] = true

	return nil
}

// Only what Appendix B needs is supported.
func responseComponent(resp *http.Response, u *url.URL) componentResolver {
	return func(it httpsfv.Item) (string, error) {
		name, _ := it.Value.(string)
		_, req := it.Params.Get("req")

		switch {
		case name == "@authority" && req && len(it.Params.Names()) == 1:
			return u.Host, nil
		case name == "@status" && len(it.Params.Names()) == 0:
			return strconv.Itoa(resp.StatusCode), nil
		case !strings.HasPrefix(name, "@"):
			return fieldValue(resp.Header, "", name, it.Params)
		}

		return "", errors.New("not supported in a directory signature")
	}
}
