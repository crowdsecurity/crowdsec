package completion

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsSafe(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"localhost", true},
		{"a1b2c3d4e5f6JTvrUvmPEtdN", true},
		{"my-machine_01.example.com", true},
		{"agent@192.168.1.1", true},
		{"bouncer@fe80::1%eth0", true},
		{"été", true},
		{"", false},
		{"web-$(id)", false},
		{"web-${HOME}", false},
		{"web-`id`", false},
		{"web;id", false},
		{"web|id", false},
		{"web&id", false},
		{"web>file", false},
		{"web<file", false},
		{"web id", false},
		{"web\tid", false},
		{"web\nid", false},
		{"web\n", false},
		{`web\id`, false},
		{`web'id`, false},
		{`web"id`, false},
		{"web*", false},
		{"~root", false},
		{"!!", false},
		{"--all", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, IsSafe(tc.name))
		})
	}
}
