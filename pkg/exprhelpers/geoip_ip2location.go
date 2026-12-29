package exprhelpers

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	ip2location "github.com/ip2location/ip2location-go/v9"
	"github.com/oschwald/geoip2-golang"
	log "github.com/sirupsen/logrus"
)

// Optional IP2Location backend.
//
// The IP2Location LITE MMDB files use the GeoLite2 City and GeoLite2 ASN record
// layout, so they are opened with the existing geoip2 readers. The IP2Location
// BIN files use a different format and are read with ip2location-go, then mapped
// to the same *geoip2.City and *geoip2.ASN records, so parsers and expr rules
// see the same fields whichever database is loaded.
//
// A database is picked up when its path is set in an environment variable, or
// when a file with one of the default names below is present in the data
// directory. Otherwise the GeoLite2 files are used as before.

const (
	envIP2LocationCity = "CROWDSEC_IP2LOCATION_CITY_DB"
	envIP2LocationASN  = "CROWDSEC_IP2LOCATION_ASN_DB"
)

var (
	ip2locationCityFiles = []string{
		"IP2LOCATION-LITE-DB11.MMDB",
		"IP2LOCATION-LITE-DB11.IPV6.BIN",
		"IP2LOCATION-LITE-DB11.BIN",
		"IP2LOCATION-LITE-DB3.MMDB",
		"IP2LOCATION-LITE-DB3.IPV6.BIN",
		"IP2LOCATION-LITE-DB3.BIN",
	}
	ip2locationASNFiles = []string{
		"IP2LOCATION-LITE-ASN.MMDB",
		"IP2LOCATION-LITE-ASN.IPV6.BIN",
		"IP2LOCATION-LITE-ASN.BIN",
	}
)

var (
	ip2locationCityBIN *ip2location.DB
	ip2locationASNBIN  *ip2location.DB
)

// europeanUnionMembers is used to fill Country.IsInEuropeanUnion for BIN
// databases, which do not carry that flag.
var europeanUnionMembers = map[string]bool{
	"AT": true, "BE": true, "BG": true, "CY": true, "CZ": true, "DE": true,
	"DK": true, "EE": true, "ES": true, "FI": true, "FR": true, "GR": true,
	"HR": true, "HU": true, "IE": true, "IT": true, "LT": true, "LU": true,
	"LV": true, "MT": true, "NL": true, "PL": true, "PT": true, "RO": true,
	"SE": true, "SI": true, "SK": true,
}

// findOptionalDB returns the path from the environment variable, or the first
// default file name that exists in datadir. An empty string means none.
func findOptionalDB(envName string, datadir string, names []string) string {
	if p := os.Getenv(envName); p != "" {
		return p
	}

	for _, name := range names {
		p := filepath.Join(datadir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}

	return ""
}

func isMMDB(path string) bool {
	r, err := openMMDB(path)
	if err != nil {
		return false
	}

	r.Close()

	return true
}

// initIP2LocationCity loads an IP2Location city database when one is configured
// or present. It reports whether a city database was loaded.
func initIP2LocationCity(datadir string) (bool, error) {
	path := findOptionalDB(envIP2LocationCity, datadir, ip2locationCityFiles)
	if path == "" {
		return false, nil
	}

	if isMMDB(path) {
		r, err := openGeoIP2(path)
		if err != nil {
			return false, fmt.Errorf("unable to open IP2Location city database %s: %w", path, err)
		}

		geoIPCityReader = r
		log.Infof("GeoIP city enrichment using IP2Location MMDB %s", path)

		return true, nil
	}

	db, err := ip2location.OpenDB(path)
	if err != nil {
		return false, fmt.Errorf("unable to open IP2Location city database %s: %w", path, err)
	}

	ip2locationCityBIN = db
	log.Infof("GeoIP city enrichment using IP2Location BIN %s", path)

	return true, nil
}

// initIP2LocationASN loads an IP2Location ASN database when one is configured
// or present. It reports whether an ASN database was loaded.
func initIP2LocationASN(datadir string) (bool, error) {
	path := findOptionalDB(envIP2LocationASN, datadir, ip2locationASNFiles)
	if path == "" {
		return false, nil
	}

	if isMMDB(path) {
		r, err := openGeoIP2(path)
		if err != nil {
			return false, fmt.Errorf("unable to open IP2Location ASN database %s: %w", path, err)
		}

		geoIPASNReader = r

		rr, err := openMMDB(path)
		if err != nil {
			return false, fmt.Errorf("unable to open IP2Location ASN database %s: %w", path, err)
		}

		geoIPRangeReader = rr
		log.Infof("GeoIP ASN enrichment using IP2Location MMDB %s", path)

		return true, nil
	}

	db, err := ip2location.OpenDB(path)
	if err != nil {
		return false, fmt.Errorf("unable to open IP2Location ASN database %s: %w", path, err)
	}

	ip2locationASNBIN = db
	log.Infof("GeoIP ASN enrichment using IP2Location BIN %s", path)

	return true, nil
}

func closeIP2Location() {
	if ip2locationCityBIN != nil {
		ip2locationCityBIN.Close()
		ip2locationCityBIN = nil
	}

	if ip2locationASNBIN != nil {
		ip2locationASNBIN.Close()
		ip2locationASNBIN = nil
	}
}

func cityLoaded() bool {
	return geoIPCityReader != nil || ip2locationCityBIN != nil
}

func asnLoaded() bool {
	return geoIPASNReader != nil || ip2locationASNBIN != nil
}

// usableField returns an empty string for the placeholder values used by the
// IP2Location BIN format ("-", "Invalid IP address.", "IPv6 address missing in IPv4 BIN.", ...).
func usableField(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "-" {
		return ""
	}

	if strings.Contains(v, " ") || strings.HasSuffix(v, ".") {
		return ""
	}

	return v
}

func ip2locationCityLookup(ip string) (*geoip2.City, error) {
	if net.ParseIP(ip) == nil {
		return nil, errors.New("invalid IP address")
	}

	rec, err := ip2locationCityBIN.Get_all(ip)
	if err != nil {
		return nil, err
	}

	city := &geoip2.City{}

	cc := usableField(rec.Country_short)
	if len(cc) != 2 {
		return city, nil
	}

	city.Country.IsoCode = cc
	city.Country.IsInEuropeanUnion = europeanUnionMembers[cc]

	if name := strings.TrimSpace(rec.Country_long); name != "" && name != "-" {
		city.Country.Names = map[string]string{"en": name}
	}

	if name := strings.TrimSpace(rec.City); name != "" && name != "-" {
		city.City.Names = map[string]string{"en": name}
	}

	city.Location.Latitude = float64(rec.Latitude)
	city.Location.Longitude = float64(rec.Longitude)

	if tz := strings.TrimSpace(rec.Timezone); tz != "" && tz != "-" && !strings.Contains(tz, " ") {
		city.Location.TimeZone = tz
	}

	if zip := strings.TrimSpace(rec.Zipcode); zip != "" && zip != "-" {
		city.Postal.Code = zip
	}

	return city, nil
}

func ip2locationASNLookup(ip string) (*geoip2.ASN, error) {
	if net.ParseIP(ip) == nil {
		return nil, errors.New("invalid IP address")
	}

	rec, err := ip2locationASNBIN.Get_all(ip)
	if err != nil {
		return nil, err
	}

	asn := &geoip2.ASN{}

	n, err := strconv.ParseUint(usableField(rec.Asn), 10, 32)
	if err != nil {
		return asn, nil //nolint:nilerr // no ASN for this IP, return an empty record
	}

	asn.AutonomousSystemNumber = uint(n)

	if org := strings.TrimSpace(rec.As); org != "" && org != "-" {
		asn.AutonomousSystemOrganization = org
	}

	return asn, nil
}
