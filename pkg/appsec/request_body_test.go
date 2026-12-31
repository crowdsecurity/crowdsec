package appsec

import (
	"bytes"
	"compress/gzip"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// The bouncer can cut an oversized body itself, so the action must apply whatever the received length.
func TestApplyBodySettingsAlreadyCut(t *testing.T) {
	var zipped bytes.Buffer

	zw := gzip.NewWriter(&zipped)
	_, err := zw.Write([]byte("user=evil"))
	require.NoError(t, err)
	require.NoError(t, zw.Flush()) // no trailer: the end of the stream was cut

	tests := []struct {
		name          string
		action        string
		body          string
		encoding      []string
		wantBody      string
		wantTruncated bool
		wantExceeded  bool
	}{
		{name: "default is drop", body: "user=evil", wantExceeded: true},
		{name: "drop", action: BodySizeActionDrop, body: "user=evil", wantExceeded: true},
		{name: "allow", action: BodySizeActionAllow, body: "user=evil"},
		{name: "partial", action: BodySizeActionPartial, body: "user=evil", wantBody: "user=evil", wantTruncated: true},
		{name: "partial, gzip", action: BodySizeActionPartial, body: zipped.String(), encoding: []string{"gzip"}, wantBody: "user=evil", wantTruncated: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			settings := BodySettings{MaxSize: 1024, Action: tc.action, Decompress: true}

			body, truncated, exceeded := applyBodySettings([]byte(tc.body), true, tc.encoding, settings, log.NewEntry(log.New()))
			require.Equal(t, tc.wantBody, string(body))
			require.Equal(t, tc.wantTruncated, truncated)
			require.Equal(t, tc.wantExceeded, exceeded)
		})
	}
}
