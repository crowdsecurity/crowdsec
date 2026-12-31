package hookreq

import (
	"net/http"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// A malformed pair must not hide the other cookies from rules.
func TestCookiesSkipMalformedPairs(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   []string
	}{
		{"trailing semicolon", "a=1; b=2;", []string{"a", "b"}},
		{"invalid name", "a=1; b c=2; d=3", []string{"a", "d"}},
		{"invalid value", `a=1; b="x; d=3`, []string{"a", "d"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Request{Header: http.Header{"Cookie": []string{tc.header}}}

			var names []string
			for _, c := range r.Cookies() {
				names = append(names, c.Name)
			}

			require.Equal(t, tc.want, names)

			require.NotNil(t, r.Cookie(tc.want[len(tc.want)-1]))
		})
	}
}

func TestCookiesParsedOnce(t *testing.T) {
	r := &Request{Header: http.Header{"Cookie": []string{"a=1; b=2"}}}

	require.Equal(t, "2", r.Cookie("b").Value)

	require.Zero(t, testing.AllocsPerRun(10, func() {
		_ = r.Cookie("b")
	}))

	require.Nil(t, r.Cookie("missing"))

	// reordering the returned slice must not reorder the cache
	cookies := r.Cookies()
	slices.Reverse(cookies)
	require.Equal(t, "a", r.Cookies()[0].Name)
}
