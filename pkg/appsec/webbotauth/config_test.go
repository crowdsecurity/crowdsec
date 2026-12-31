package webbotauth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigSettings(t *testing.T) {
	hour := time.Hour
	zero := time.Duration(0)
	negative := -time.Second
	ignore := UnavailableBodyIgnore
	drop := "drop"

	tests := []struct {
		name    string
		cfg     *Config
		want    Settings
		wantErr string
	}{
		{
			name: "nil config gives defaults",
			want: Settings{MaxLifetime: DefaultMaxLifetime, ClockSkew: DefaultClockSkew, UnavailableBody: UnavailableBodyInvalid},
		},
		{
			name: "set fields override defaults",
			cfg:  &Config{MaxLifetime: &hour, UnavailableBody: &ignore},
			want: Settings{MaxLifetime: time.Hour, ClockSkew: DefaultClockSkew, UnavailableBody: UnavailableBodyIgnore},
		},
		{
			name: "zero clock skew is allowed",
			cfg:  &Config{ClockSkew: &zero},
			want: Settings{MaxLifetime: DefaultMaxLifetime, UnavailableBody: UnavailableBodyInvalid},
		},
		{name: "zero lifetime", cfg: &Config{MaxLifetime: &zero}, wantErr: "max_lifetime"},
		{name: "negative skew", cfg: &Config{ClockSkew: &negative}, wantErr: "clock_skew"},
		{name: "unknown unavailable_body", cfg: &Config{UnavailableBody: &drop}, wantErr: `"drop" is not one of`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.cfg.Settings()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
