package lokiclient

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCountEntries(t *testing.T) {
	tests := []struct {
		name    string
		streams []Stream
		want    int
	}{
		{name: "no stream", want: 0},
		{name: "one stream", streams: []Stream{{Entries: make([]Entry, 3)}}, want: 3},
		{name: "several streams", streams: []Stream{{Entries: make([]Entry, 5)}, {Entries: make([]Entry, 5)}}, want: 10},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, countEntries(LokiQueryRangeResponse{Data: Data{Result: tc.streams}}))
		})
	}
}
