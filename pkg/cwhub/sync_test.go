package cwhub

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewLocalItemHeader(t *testing.T) {
	for _, tc := range []struct {
		name        string
		content     string
		wantName    string
		description string
	}{
		{
			name:        "name and description",
			content:     "name: custom/collection\ndescription: A local collection\n",
			wantName:    "custom/collection",
			description: "A local collection",
		},
		{
			name:     "filename fallback without description",
			content:  "{}\n",
			wantName: "foobar.yaml",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub, err := testHub(t, "{}")
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), "foobar.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o644))

			item, err := newLocalItem(hub, path, &itemSpec{fname: "foobar.yaml", ftype: COLLECTIONS})
			require.NoError(t, err)
			require.Equal(t, tc.wantName, item.Name)
			require.Equal(t, tc.description, item.Description)
		})
	}
}
