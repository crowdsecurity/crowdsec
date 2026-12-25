package leakybucket

import (
	"sync"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// Only meaningful with -race: with several bucket routines, buckets are created concurrently.
func TestConcurrentBucketCreation(t *testing.T) {
	const (
		routines          = 8
		bucketsPerRoutine = 200
	)

	f := &BucketFactory{
		Spec:   BucketSpec{Name: "test", Capacity: 1},
		logger: log.NewEntry(log.StandardLogger()),
	}

	var wg sync.WaitGroup

	names := make([][]string, routines)

	for i := range routines {
		wg.Go(func() {
			for range bucketsPerRoutine {
				names[i] = append(names[i], NewLeakyFromFactory(f).Uuid)
			}
		})
	}

	wg.Wait()

	for _, routineNames := range names {
		for _, name := range routineNames {
			require.Regexp(t, `^[a-z]+-[a-z]+$`, name)
		}
	}
}
