package webbotauth

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dunglas/httpsfv"
	"github.com/stretchr/testify/require"
)

// The RFC 9421 Appendix B.2 test request.
func rfc9421Request() *RequestView {
	return &RequestView{
		Method:        "POST",
		Authority:     "example.com",
		RequestTarget: "/foo?param=Value&Pet=dog",
		Header: http.Header{
			"Date":           {"Tue, 20 Apr 2021 02:07:55 GMT"},
			"Content-Type":   {"application/json"},
			"Content-Digest": {"sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"},
			"Content-Length": {"18"},
		},
		Body:         []byte(`{"hello": "world"}`),
		BodyComplete: true,
	}
}

func TestSignatureBaseRFC9421(t *testing.T) {
	// B.2.6 minus content-length, which we refuse: it describes the bouncer's request.
	want := strings.Replace(rfc9421B26Base, "\"content-length\": 18\n", "", 1)
	want = strings.Replace(want, ` "content-length")`, ")", 1)

	got, err := buildSignatureBase(mustInnerList(t,
		`("date" "@method" "@path" "@authority" "content-type");created=1618884473;keyid="test-key-ed25519"`), requestComponent(rfc9421Request(), formEncode))
	require.NoError(t, err)
	require.Equal(t, want, string(got))

	_, err = buildSignatureBase(mustInnerList(t,
		`("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`), requestComponent(rfc9421Request(), formEncode))
	require.ErrorIs(t, err, errComponentUnsupported)
}

func TestComponentValues(t *testing.T) {
	req := func(target string) *RequestView {
		return &RequestView{Method: "GET", Authority: "Example.COM:443", RequestTarget: target}
	}

	tests := []struct {
		name    string
		r       *RequestView
		item    string
		want    string
		wantErr error
	}{
		{name: "authority lowercased, default port dropped", r: req("/"), item: `"@authority"`, want: "example.com"},
		{name: "target-uri assumes https", r: req("/a?b=1"), item: `"@target-uri"`, want: "https://example.com/a?b=1"},
		{name: "empty path is a slash", r: req("?x=1"), item: `"@path"`, want: "/"},
		{name: "path is not decoded", r: req("/a%2Fb?x"), item: `"@path"`, want: "/a%2Fb"},
		{name: "absent query is a lone ?", r: req("/a"), item: `"@query"`, want: "?"},
		{name: "query is not decoded", r: req("/a?baz=bat%2Dman"), item: `"@query"`, want: "?baz=bat%2Dman"},
		{name: "request-target as received", r: req("/a?b"), item: `"@request-target"`, want: "/a?b"},
		{name: "query-param", r: req("/?param=value&foo=bar&baz=batman&qux="), item: `"@query-param";name="baz"`, want: "batman"},
		{name: "query-param empty value", r: req("/?qux="), item: `"@query-param";name="qux"`, want: ""},
		{name: "query-param re-encoded", r: req("/?var=this%20is+a%20big%0Avalue"), item: `"@query-param";name="var"`, want: "this%20is%20a%20big%0Avalue"},
		{name: "query-param absent", r: req("/?a=1"), item: `"@query-param";name="b"`, wantErr: errComponent},
		{name: "query-param repeated", r: req("/?a=1&a=2"), item: `"@query-param";name="a"`, wantErr: errComponent},
		{name: "status is response-only", r: req("/"), item: `"@status"`, wantErr: errComponent},
		{name: "req on a request", r: req("/"), item: `"@method";req`, wantErr: errComponent},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			item, err := httpsfv.UnmarshalItem([]string{tc.item})
			require.NoError(t, err)

			got, err := requestComponent(tc.r, formEncode)(item)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
