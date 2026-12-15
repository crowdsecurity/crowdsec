// Package hookreq defines `req` for appsec hooks and alert context: a fixed
// subset of *http.Request, so the expr API doesn't grow with net/http.
package hookreq

import (
	"net/http"
	"net/url"
	"slices"
)

type Request struct {
	RemoteAddr string
	Method     string
	Host       string
	RequestURI string
	Proto      string
	ProtoMajor int
	ProtoMinor int
	URL        *url.URL
	Header     http.Header

	cookies []*http.Cookie
}

func New(r *http.Request) *Request {
	if r == nil {
		return nil
	}

	return &Request{
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Host:       r.Host,
		RequestURI: r.RequestURI,
		Proto:      r.Proto,
		ProtoMajor: r.ProtoMajor,
		ProtoMinor: r.ProtoMinor,
		URL:        r.URL,
		Header:     r.Header,
	}
}

func (r *Request) UserAgent() string {
	return r.Header.Get("User-Agent")
}

func (r *Request) Referer() string {
	return r.Header.Get("Referer")
}

// Parsed once, on first use. Not http.ParseCookie: it rejects the whole header
// on one malformed pair, where net/http skips the pair.
func (r *Request) parsedCookies() []*http.Cookie {
	if r.cookies == nil {
		r.cookies = (&http.Request{Header: r.Header}).Cookies()
	}

	return r.cookies
}

// Cookie returns nil when missing, not http.ErrNoCookie: expr turns a returned
// error into a failed expression, so rules couldn't test for absence.
func (r *Request) Cookie(name string) *http.Cookie {
	for _, c := range r.parsedCookies() {
		if c.Name == name {
			return c
		}
	}

	return nil
}

// Cookies returns a copy: callers like JA4H sort it in place.
func (r *Request) Cookies() []*http.Cookie {
	return slices.Clone(r.parsedCookies())
}
