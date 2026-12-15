//go:build linux || freebsd || netbsd || openbsd || solaris || !windows

package csplugin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/cstest"
)

func TestGetPluginNameAndTypeFromPath(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		want        string
		want1       string
		expectedErr string
	}{
		{
			name:  "valid plugin name, single dash",
			path:  "/path/to/notification-gitter",
			want:  "notification",
			want1: "gitter",
		},
		{
			name:        "invalid plugin name",
			path:        "/path/to/gitter",
			expectedErr: "plugin name /path/to/gitter is invalid. Name should be like {type-name}",
		},
		{
			name:  "valid plugin name, multiple dash",
			path:  "/path/to/notification-instant-slack",
			want:  "notification-instant",
			want1: "slack",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, got1, err := getPluginTypeAndSubtypeFromPath(tc.path)
			cstest.RequireErrorContains(t, err, tc.expectedErr)

			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.want1, got1)
		})
	}
}

func TestPluginIsValid(t *testing.T) {
	newPlugin := func(t *testing.T, mode os.FileMode) string {
		t.Helper()

		path := filepath.Join(t.TempDir(), "notification-test")
		require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"), mode))
		// os.WriteFile is subject to the umask, set the mode explicitly
		require.NoError(t, os.Chmod(path, mode))

		return path
	}

	t.Run("owned by the current user", func(t *testing.T) {
		require.NoError(t, pluginIsValid(newPlugin(t, 0o755)))
	})

	// Plugins shipped by a package manager or a container image belong to root:
	// a broker that runs as another user cannot modify them, so they are valid.
	t.Run("owned by root while the broker is not root", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("the broker runs as root, root-owned plugins are covered by the current user case")
		}

		require.NoError(t, pluginIsValid("/bin/sh"))
	})

	t.Run("group writable", func(t *testing.T) {
		cstest.RequireErrorContains(t, pluginIsValid(newPlugin(t, 0o775)), "group writable")
	})

	t.Run("world writable", func(t *testing.T) {
		cstest.RequireErrorContains(t, pluginIsValid(newPlugin(t, 0o757)), "world writable")
	})

	t.Run("setgid", func(t *testing.T) {
		cstest.RequireErrorContains(t, pluginIsValid(newPlugin(t, 0o755|os.ModeSetgid)), "setgid")
	})

	t.Run("setuid", func(t *testing.T) {
		cstest.RequireErrorContains(t, pluginIsValid(newPlugin(t, 0o755|os.ModeSetuid)), "setuid")
	})

	t.Run("does not exist", func(t *testing.T) {
		cstest.RequireErrorContains(t, pluginIsValid(filepath.Join(t.TempDir(), "notification-missing")), "does not exist")
	})
}

func TestPluginOwnerIsTrusted(t *testing.T) {
	tests := []struct {
		name      string
		ownerUID  uint32
		brokerUID uint32
		want      bool
	}{
		{
			name:      "plugin owned by root",
			ownerUID:  0,
			brokerUID: 1000,
			want:      true,
		},
		{
			name:      "plugin owned by the user running the broker",
			ownerUID:  1000,
			brokerUID: 1000,
			want:      true,
		},
		{
			name:      "broker running as root",
			ownerUID:  0,
			brokerUID: 0,
			want:      true,
		},
		{
			name:      "plugin owned by another user",
			ownerUID:  1001,
			brokerUID: 1000,
			want:      false,
		},
		{
			name:      "plugin owned by another user, broker running as root",
			ownerUID:  1001,
			brokerUID: 0,
			want:      false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, pluginOwnerIsTrusted(tc.ownerUID, tc.brokerUID))
		})
	}
}
