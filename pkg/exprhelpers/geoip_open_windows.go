package exprhelpers

import (
	"os"

	"github.com/oschwald/geoip2-golang"
	"github.com/oschwald/maxminddb-golang"
)

// On Windows the databases are read in memory instead of mapped: older versions refuse to
// delete a mapped file, which breaks hub updates, and renaming a new file over it silently
// zeroes the pages that were not read yet.

func openGeoIP2(path string) (*geoip2.Reader, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return geoip2.FromBytes(b)
}

func openMMDB(path string) (*maxminddb.Reader, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return maxminddb.FromBytes(b)
}
