package database

import (
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/csnet"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
)

// Compare the lookups with net/netip, on random networks of all sizes.
func TestQueryDecisionContainingIP(t *testing.T) {
	ctx := t.Context()
	client := getDBClient(t, ctx)

	rnd := rand.New(rand.NewSource(1))

	// few distinct bytes, to get overlapping networks
	randomAddr := func(size int) netip.Addr {
		b := make([]byte, size)
		for i := range b {
			b[i] = []byte{0x00, 0x7f, 0x80, 0xff}[rnd.Intn(4)]
		}

		addr, _ := netip.AddrFromSlice(b)

		return addr
	}

	randomPrefix := func(size int) netip.Prefix {
		return netip.PrefixFrom(randomAddr(size), rnd.Intn(size*8+1)).Masked()
	}

	var (
		prefixes []netip.Prefix
		creates  []*ent.DecisionCreate
	)

	for i := range 600 {
		prefix := randomPrefix([]int{4, 16}[i%2])
		prefixes = append(prefixes, prefix)

		rng, err := csnet.NewRange(prefix.String())
		require.NoError(t, err)

		creates = append(creates, client.Ent.Decision.Create().
			SetUntil(time.Now().UTC().Add(time.Hour)).
			SetScenario("test").
			SetType("ban").
			SetScope("Range").
			SetValue(prefix.String()).
			SetOrigin("test").
			SetStartIP(rng.Start.Addr).
			SetStartSuffix(rng.Start.Sfx).
			SetEndIP(rng.End.Addr).
			SetEndSuffix(rng.End.Sfx).
			SetIPSize(int64(rng.Size())))
	}

	require.NoError(t, client.Ent.Decision.CreateBulk(creates...).Exec(ctx))

	for i := range 400 {
		size := []int{4, 16}[i%2]
		query := netip.PrefixFrom(randomAddr(size), size*8)
		value := query.Addr().String()

		if i%4 > 1 {
			query = randomPrefix(size)
			value = query.String()
		}

		want := []string{}

		for _, prefix := range prefixes {
			if prefix.Bits() <= query.Bits() && prefix.Contains(query.Addr()) {
				want = append(want, prefix.String())
			}
		}

		decisions, err := client.QueryDecisionWithFilter(ctx, map[string][]string{"ip": {value}})
		require.NoError(t, err)

		got := []string{}
		for _, d := range decisions {
			got = append(got, d.Value)
		}

		assert.ElementsMatch(t, want, got, value)
	}
}
