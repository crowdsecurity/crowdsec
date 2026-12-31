package webbotauth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// testdata/*.json are the live directories as served on 2026-12-17.
func TestParseJWKSLiveDirectories(t *testing.T) {
	tests := []struct {
		file        string
		wantKeys    int
		wantAliases int
		wantExpiry  bool
	}{
		{file: "chatgpt.json", wantKeys: 4, wantExpiry: true},
		{file: "browserbase.json", wantKeys: 2},
		// Served on 2026-12-22. No kid members: keys are known by thumbprint only.
		{file: "cloudflare-browser-run.json", wantKeys: 3},
		// Short kid labels instead of thumbprints: each is an alias, with a warning.
		{file: "agent-bot-goog.json", wantKeys: 5, wantAliases: 5},
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", tc.file))
			require.NoError(t, err)

			keys, warnings, err := ParseJWKS(data)
			require.NoError(t, err)
			require.Len(t, keys, tc.wantKeys)
			require.Len(t, warnings, tc.wantAliases, "%q", warnings)

			aliases := 0

			for _, k := range keys {
				require.Empty(t, k.Unsupported)
				require.Equal(t, AlgEd25519, k.Algorithm)
				require.Equal(t, tc.wantExpiry, k.Expires != nil)

				if k.KidIsAlias() {
					aliases++
				}
			}

			require.Equal(t, tc.wantAliases, aliases)
		})
	}
}
