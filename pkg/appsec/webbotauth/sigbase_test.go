package webbotauth

import (
	"net/http"
	"testing"

	"github.com/dunglas/httpsfv"
	"github.com/stretchr/testify/require"
)

func fieldResolver(h http.Header) componentResolver {
	return func(it httpsfv.Item) (string, error) {
		name, _ := it.Value.(string)
		return fieldValue(h, "", name, it.Params)
	}
}

func TestFieldValue(t *testing.T) {
	tests := []struct {
		name    string
		h       http.Header
		item    string
		want    string
		wantErr error
	}{
		{name: "field lines trimmed and joined", h: http.Header{"Cache-Control": {" max-age=60 ", "must-revalidate"}}, item: `"cache-control"`, want: "max-age=60, must-revalidate"},
		{name: "absent field", h: http.Header{}, item: `"accept"`, wantErr: errComponent},
		{name: "host field is the forwarded authority", item: `"host"`, want: "Example.COM:443"},
		{name: "bs wraps each line", h: http.Header{"X-A": {"a", "b"}}, item: `"x-a";bs`, want: ":YQ==:, :Yg==:"},
		{name: "bs with key", h: http.Header{"X-A": {"a=1"}}, item: `"x-a";bs;key="a"`, wantErr: errComponent},
		{name: "key selects a member", h: http.Header{"Signature-Agent": {`a="https://x.test", b="https://y.test"`}}, item: `"signature-agent";key="b"`, want: `"https://y.test"`},
		{name: "key absent from dictionary", h: http.Header{"Signature-Agent": {`a="https://x.test"`}}, item: `"signature-agent";key="b"`, wantErr: errComponent},
		{name: "sf re-serializes a known dictionary", h: http.Header{"Content-Digest": {"sha-256=:AAAA:,  sha-512=:BBBB:"}}, item: `"content-digest";sf`, want: "sha-256=:AAAA:, sha-512=:BBBB:"},
		{name: "sf on an unknown field", h: http.Header{"X-A": {"1"}}, item: `"x-a";sf`, wantErr: errComponentUnsupported},
		{name: "hop header", h: http.Header{"Transfer-Encoding": {"chunked"}}, item: `"transfer-encoding"`, wantErr: errComponentUnsupported},
		{name: "trailer", h: http.Header{"X-A": {"1"}}, item: `"x-a";tr`, wantErr: errComponentUnsupported},
		{name: "unknown parameter", h: http.Header{"X-A": {"1"}}, item: `"x-a";zz`, wantErr: errComponent},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			item, err := httpsfv.UnmarshalItem([]string{tc.item})
			require.NoError(t, err)

			name, _ := item.Value.(string)

			got, err := fieldValue(tc.h, "Example.COM:443", name, item.Params)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestSignatureBaseErrors(t *testing.T) {
	h := http.Header{"X-A": {"1"}}

	_, err := buildSignatureBase(mustInnerList(t, `("x-a" "x-a");created=1`), fieldResolver(h))
	require.ErrorIs(t, err, errComponent, "duplicate component")

	h.Set("X-Name", "caf\xc3\xa9")
	_, err = buildSignatureBase(mustInnerList(t, `("x-name");created=1`), fieldResolver(h))
	require.ErrorIs(t, err, errComponent, "non-ASCII value")
}

func TestFieldValueDoesNotRewriteHeaders(t *testing.T) {
	h := http.Header{"X-A": {"  padded  "}}

	_, err := fieldValue(h, "", "x-a", httpsfv.NewParams())
	require.NoError(t, err)
	require.Equal(t, "  padded  ", h.Get("X-A"))
}
