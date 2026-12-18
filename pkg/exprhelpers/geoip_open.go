//go:build !windows

package exprhelpers

import (
	"github.com/oschwald/geoip2-golang"
	"github.com/oschwald/maxminddb-golang"
)

func openGeoIP2(path string) (*geoip2.Reader, error) {
	return geoip2.Open(path)
}

func openMMDB(path string) (*maxminddb.Reader, error) {
	return maxminddb.Open(path)
}
