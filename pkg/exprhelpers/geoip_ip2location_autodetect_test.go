package exprhelpers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/oschwald/geoip2-golang"
	"github.com/stretchr/testify/require"
)

func TestGeoIPIP2LocationAutoDetectInDataDir(t *testing.T) {
	resetGeoIPForTest(t)
	t.Cleanup(func() { GeoIPClose() })

	src := os.Getenv("IP2LOCATION_TEST_DATA")
	if src == "" {
		t.Skip("IP2LOCATION_TEST_DATA is not set")
	}

	dir := t.TempDir()
	for _, name := range []string{"IP2LOCATION-LITE-DB11.BIN", "IP2LOCATION-LITE-ASN.MMDB"} {
		if _, err := os.Stat(filepath.Join(src, name)); err != nil {
			t.Skipf("%s not found", name)
		}
		require.NoError(t, os.Symlink(filepath.Join(src, name), filepath.Join(dir, name)))
	}

	// No GeoLite2 files in dir: the IP2Location files alone must be enough.
	require.NoError(t, GeoIPInit(dir))
	require.NotNil(t, ip2locationCityBIN)
	require.Nil(t, ip2locationASNBIN)
	require.NotNil(t, geoIPASNReader)

	require.Equal(t, "US", IPToCountryString("8.8.8.8"))
	require.Empty(t, IPToCountryString("2001:4860:4860::8888"))

	r, err := GeoIPASNEnrich("1.1.1.1")
	require.NoError(t, err)
	a, ok := r.(*geoip2.ASN)
	require.True(t, ok)
	require.Equal(t, uint(13335), a.AutonomousSystemNumber)
}
