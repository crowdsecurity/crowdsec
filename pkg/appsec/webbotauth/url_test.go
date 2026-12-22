package webbotauth

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeURL(t *testing.T) {
	const dir = "https://example.com/.well-known/http-message-signatures-directory"

	tests := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "already normal", in: dir, want: dir},
		{name: "scheme and host case", in: "HTTPS://Example.COM/.well-known/http-message-signatures-directory", want: dir},
		{name: "default port dropped", in: "https://example.com:443/.well-known/http-message-signatures-directory", want: dir},
		{name: "empty port dropped", in: "https://example.com:/.well-known/http-message-signatures-directory", want: dir},
		{name: "other port kept", in: "https://example.com:8443/x", want: "https://example.com:8443/x"},
		{name: "dot segments", in: "https://example.com/a/./b/../../.well-known/x/../http-message-signatures-directory", want: dir},
		{name: "dot segments above root", in: "https://example.com/../../x", want: "https://example.com/x"},
		{name: "encoded dot segments", in: "https://example.com/a/%2E%2e/x", want: "https://example.com/x"},
		{name: "escaped unreserved decoded", in: "https://example.com/%7Euser/%61", want: "https://example.com/~user/a"},
		{name: "escape hex uppercased", in: "https://example.com/a%2fb", want: "https://example.com/a%2Fb"},
		{name: "path case kept", in: "https://example.com/Keys", want: "https://example.com/Keys"},
		{name: "double slash kept", in: "https://example.com//x/", want: "https://example.com//x/"},
		{name: "empty path", in: "https://example.com", want: "https://example.com/"},
		{name: "query dropped", in: dir + "?v=2", want: dir},
		{name: "empty query dropped", in: dir + "?", want: dir},
		{name: "ipv6 host", in: "https://[2001:DB8::1]:443/k", want: "https://[2001:db8::1]/k"},
		{name: "http rejected", in: "http://example.com/x", wantErr: "must use https"},
		{name: "no scheme rejected", in: "example.com/x", wantErr: "must use https"},
		{name: "fragment rejected", in: dir + "#frag", wantErr: "fragment"},
		{name: "empty fragment rejected", in: dir + "#", wantErr: "fragment"},
		{name: "userinfo rejected", in: "https://user:pass@example.com/x", wantErr: "userinfo"},
		{name: "empty userinfo rejected", in: "https://@example.com/x", wantErr: "userinfo"},
		{name: "opaque rejected", in: "https:example.com/x", wantErr: "no host"},
		{name: "no host", in: "https:///x", wantErr: "no host"},
		{name: "bad escape", in: "https://example.com/%zz", wantErr: "invalid directory URL"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeURL(tc.in)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRemoveDotSegments(t *testing.T) {
	// RFC 3986 §5.2.4 examples.
	tests := []struct{ in, want string }{
		{"/a/b/c/./../../g", "/a/g"},
		{"mid/content=5/../6", "mid/6"},
		{"/a/b/..", "/a/"},
		{"/a/b/.", "/a/b/"},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			require.Equal(t, tc.want, removeDotSegments(tc.in))
		})
	}
}
