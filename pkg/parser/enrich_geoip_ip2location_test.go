package parser

import (
	"os"
	"path/filepath"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/exprhelpers"
)

func TestGeoIpEnrichersWithIP2LocationBIN(t *testing.T) {
	dir := os.Getenv("IP2LOCATION_TEST_DATA")
	if dir == "" {
		t.Skip("IP2LOCATION_TEST_DATA is not set")
	}

	city := filepath.Join(dir, "IP2LOCATION-LITE-DB11.IPV6.BIN")
	asn := filepath.Join(dir, "IP2LOCATION-LITE-ASN.BIN")

	for _, p := range []string{city, asn} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s not found", p)
		}
	}

	t.Setenv("CROWDSEC_IP2LOCATION_CITY_DB", city)
	t.Setenv("CROWDSEC_IP2LOCATION_ASN_DB", asn)

	require.NoError(t, exprhelpers.GeoIPInit(t.TempDir()))
	t.Cleanup(exprhelpers.GeoIPClose)

	logger := log.NewEntry(log.StandardLogger())

	got, err := GeoIpCity("217.160.0.1", nil, logger)
	require.NoError(t, err)
	require.Equal(t, "DE", got["IsoCode"])
	require.Equal(t, "true", got["IsInEU"])
	require.NotEmpty(t, got["Latitude"])

	got, err = GeoIpASN("8.8.8.8", nil, logger)
	require.NoError(t, err)
	require.Equal(t, "15169", got["ASNNumber"])
	require.Equal(t, "Google LLC", got["ASNOrg"])
}
