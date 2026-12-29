package exprhelpers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/oschwald/geoip2-golang"
	"github.com/stretchr/testify/require"
)

func resetGeoIPForTest(t *testing.T) {
	t.Helper()

	for _, env := range []string{envIP2LocationCity, envIP2LocationASN} {
		t.Setenv(env, "")
	}

	GeoIPClose()
	geoIPCityReader = nil
	geoIPASNReader = nil
	geoIPRangeReader = nil
}

func TestGeoIPDefaultGeoLite2(t *testing.T) {
	resetGeoIPForTest(t)
	t.Cleanup(func() { GeoIPClose() })

	require.NoError(t, GeoIPInit("../parser/testdata/"))

	require.Equal(t, "GB", IPToCountryString("2.125.160.216"))

	r, err := GeoIPASNEnrich("1.0.0.1")
	require.NoError(t, err)
	asn, ok := r.(*geoip2.ASN)
	require.True(t, ok)
	require.Equal(t, uint(15169), asn.AutonomousSystemNumber)
}

func ip2locationTestFile(t *testing.T, name string) string {
	t.Helper()

	dir := os.Getenv("IP2LOCATION_TEST_DATA")
	if dir == "" {
		t.Skip("IP2LOCATION_TEST_DATA is not set")
	}

	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("%s not found", p)
	}

	return p
}

func TestGeoIPIP2LocationBIN(t *testing.T) {
	resetGeoIPForTest(t)
	t.Cleanup(func() { GeoIPClose() })

	city := ip2locationTestFile(t, "IP2LOCATION-LITE-DB11.IPV6.BIN")
	asn := ip2locationTestFile(t, "IP2LOCATION-LITE-ASN.BIN")

	t.Setenv(envIP2LocationCity, city)
	t.Setenv(envIP2LocationASN, asn)

	require.NoError(t, GeoIPInit("../parser/testdata/"))
	require.NotNil(t, ip2locationCityBIN)
	require.NotNil(t, ip2locationASNBIN)

	require.Equal(t, "US", IPToCountryString("8.8.8.8"))
	require.Equal(t, "DE", IPToCountryString("217.160.0.1"))
	require.Equal(t, "US", IPToCountryString("2001:4860:4860::8888"))
	require.Empty(t, IPToCountryString("192.168.0.1"))

	r, err := GeoIPEnrich("217.160.0.1")
	require.NoError(t, err)
	c, ok := r.(*geoip2.City)
	require.True(t, ok)
	require.Equal(t, "DE", c.Country.IsoCode)
	require.True(t, c.Country.IsInEuropeanUnion)
	require.NotZero(t, c.Location.Latitude)

	r, err = GeoIPASNEnrich("8.8.8.8")
	require.NoError(t, err)
	a, ok := r.(*geoip2.ASN)
	require.True(t, ok)
	require.Equal(t, uint(15169), a.AutonomousSystemNumber)
	require.Equal(t, "Google LLC", a.AutonomousSystemOrganization)

	_, err = GeoIPEnrich("not-an-ip")
	require.Error(t, err)
}

func TestGeoIPIP2LocationMMDB(t *testing.T) {
	resetGeoIPForTest(t)
	t.Cleanup(func() { GeoIPClose() })

	city := ip2locationTestFile(t, "IP2LOCATION-LITE-DB11.MMDB")
	asn := ip2locationTestFile(t, "IP2LOCATION-LITE-ASN.MMDB")

	t.Setenv(envIP2LocationCity, city)
	t.Setenv(envIP2LocationASN, asn)

	require.NoError(t, GeoIPInit("../parser/testdata/"))
	require.Nil(t, ip2locationCityBIN)
	require.NotNil(t, geoIPCityReader)

	require.Equal(t, "US", IPToCountryString("8.8.8.8"))
	require.Equal(t, "DE", IPToCountryString("217.160.0.1"))

	r, err := GeoIPEnrich("217.160.0.1")
	require.NoError(t, err)
	c, ok := r.(*geoip2.City)
	require.True(t, ok)
	require.True(t, c.Country.IsInEuropeanUnion)

	r, err = GeoIPASNEnrich("8.8.8.8")
	require.NoError(t, err)
	a, ok := r.(*geoip2.ASN)
	require.True(t, ok)
	require.Equal(t, uint(15169), a.AutonomousSystemNumber)

	r, err = GeoIPRangeEnrich("8.8.8.8")
	require.NoError(t, err)
	require.NotNil(t, r)
}

func TestGeoIPIP2LocationBadFileFallsBack(t *testing.T) {
	resetGeoIPForTest(t)
	t.Cleanup(func() { GeoIPClose() })

	bad := filepath.Join(t.TempDir(), "bad.BIN")
	require.NoError(t, os.WriteFile(bad, []byte("not a database"), 0o600))
	t.Setenv(envIP2LocationCity, bad)

	require.NoError(t, GeoIPInit("../parser/testdata/"))
	require.Nil(t, ip2locationCityBIN)
	require.Equal(t, "GB", IPToCountryString("2.125.160.216"))
}
