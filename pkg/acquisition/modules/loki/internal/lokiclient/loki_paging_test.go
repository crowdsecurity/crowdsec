package lokiclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/tomb.v2"
)

func TestOneShotPagingMultipleStreams(t *testing.T) {
	base := time.Now().Add(-time.Minute).UnixNano()

	// fake Loki: 30 entries in 2 streams, limit applies to the total
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		values := [2][]string{}
		sent := 0

		for i := range 30 {
			ts := base + int64(i)
			if ts >= start && sent < limit {
				values[i%2] = append(values[i%2], fmt.Sprintf(`["%d","line %d"]`, ts, i))
				sent++
			}
		}

		fmt.Fprintf(w, `{"data":{"result":[{"values":[%s]},{"values":[%s]}]}}`,
			strings.Join(values[0], ","), strings.Join(values[1], ","))
	}))
	defer srv.Close()

	lc := NewLokiClient(Config{LokiURL: srv.URL, LokiPrefix: "/", Since: time.Hour, Limit: 10})
	lc.SetTomb(&tomb.Tomb{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	read := 0
	for resp := range lc.QueryRange(ctx, false) {
		for _, stream := range resp.Data.Result {
			read += len(stream.Entries)
		}
	}

	require.Equal(t, 30, read)
}
