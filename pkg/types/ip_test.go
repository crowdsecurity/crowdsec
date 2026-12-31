package types

import (
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIP2Int(t *testing.T) {
	tEmpty := net.IP{}

	_, _, _, err := IP2Ints(tEmpty)
	if !strings.Contains(err.Error(), "unexpected len 0 for <nil>") {
		t.Fatalf("unexpected: %s", err)
	}
}

func TestRange2Int(t *testing.T) {
	tEmpty := net.IPNet{}
	// empty item
	_, _, _, _, _, err := Range2Ints(tEmpty)
	if !strings.Contains(err.Error(), "converting first ip in range") {
		t.Fatalf("unexpected: %s", err)
	}
}

func TestAdd2Int(t *testing.T) {
	tests := []struct {
		in_addr       string
		exp_sz        int
		exp_start_ip  int64
		exp_start_sfx int64
		exp_end_ip    int64
		exp_end_sfx   int64
		exp_error     string
	}{
		{
			in_addr: "7FFF:FFFF:FFFF:FFFF:aaaa:aaaa:aaaa:fff7",

			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64 + 0x7FFFFFFFFFFFFFFF,
			exp_start_sfx: -math.MaxInt64 + 0xaaaaaaaaaaaafff7,
			exp_end_ip:    -math.MaxInt64 + 0x7FFFFFFFFFFFFFFF,
			exp_end_sfx:   -math.MaxInt64 + 0xaaaaaaaaaaaafff7,
		},
		{
			in_addr: "aaaa:aaaa:aaaa:aaaa:aaaa:aaaa:aaaa:fff7",

			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64 + 0xaaaaaaaaaaaaaaaa,
			exp_start_sfx: -math.MaxInt64 + 0xaaaaaaaaaaaafff7,
			exp_end_ip:    -math.MaxInt64 + 0xaaaaaaaaaaaaaaaa,
			exp_end_sfx:   -math.MaxInt64 + 0xaaaaaaaaaaaafff7,
		},
		{
			in_addr: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff7",
			/*ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff*/

			exp_sz:        16,
			exp_start_ip:  math.MaxInt64,
			exp_start_sfx: -math.MaxInt64 + 0xfffffffffffffff7,
			exp_end_ip:    math.MaxInt64,
			exp_end_sfx:   -math.MaxInt64 + 0xfffffffffffffff7,
		},
		{
			in_addr: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			/*ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff*/

			exp_sz:        16,
			exp_start_ip:  math.MaxInt64,
			exp_start_sfx: math.MaxInt64,
			exp_end_ip:    math.MaxInt64,
			exp_end_sfx:   math.MaxInt64,
		},
		{
			in_addr: "::",
			/*::*/

			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64,
			exp_start_sfx: -math.MaxInt64,
			exp_end_ip:    -math.MaxInt64,
			exp_end_sfx:   -math.MaxInt64,
		},
		{
			in_addr: "2001:db8::",
			/*2001:db8:: -> 2001:db8::*/
			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64 + 0x20010DB800000000,
			exp_start_sfx: -math.MaxInt64,
			exp_end_ip:    -math.MaxInt64 + 0x20010DB800000000,
			exp_end_sfx:   -math.MaxInt64,
		},
		{
			in_addr: "2001:db8:0000:0000:0000:0000:0000:00ff",
			/*2001:db8:0000:0000:0000:0000:0000:00ff*/
			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64 + 0x20010DB800000000,
			exp_start_sfx: -math.MaxInt64 + 0xFF,
			exp_end_ip:    -math.MaxInt64 + 0x20010DB800000000,
			exp_end_sfx:   -math.MaxInt64 + 0xFF,
		},
		{
			in_addr: "1.2.3.4",
			/*1.2.3.4*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64 + 0x01020304,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0x01020304,
			exp_end_sfx:   0,
		},
		{
			in_addr: "::/0",
			/*:: -> ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff*/

			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64,
			exp_start_sfx: -math.MaxInt64,
			exp_end_ip:    math.MaxInt64,
			exp_end_sfx:   math.MaxInt64,
		},
		{
			in_addr: "::/64",
			/*:: -> 0000:0000:0000:0000:ffff:ffff:ffff:ffff*/
			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64,
			exp_start_sfx: -math.MaxInt64,
			exp_end_ip:    -math.MaxInt64,
			exp_end_sfx:   math.MaxInt64,
		},
		{
			in_addr: "2001:db8::/109",
			/*2001:db8:: -> 2001:db8:0000:0000:0000:0000:0007:ffff*/
			exp_sz:        16,
			exp_start_ip:  -math.MaxInt64 + 0x20010DB800000000,
			exp_start_sfx: -math.MaxInt64,
			exp_end_ip:    -math.MaxInt64 + 0x20010DB800000000,
			exp_end_sfx:   -math.MaxInt64 + 0x7FFFF,
		},
		{
			in_addr: "0.0.0.0/0",
			/*0.0.0.0 -> 255.255.255.255*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0xFFFFFFFF,
			exp_end_sfx:   0,
		},
		{
			in_addr: "0.0.0.0/16",
			/*0.0.0.0 -> 0.0.255.255*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0x0000FFFF,
			exp_end_sfx:   0,
		},
		{
			in_addr: "255.255.0.0/16",
			/*255.255.0.0 -> 255.255.255.255*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64 + 0xFFFF0000,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0xFFFFFFFF,
			exp_end_sfx:   0,
		},
		{
			in_addr: "1.2.3.0/24",
			/*1.2.3.0 -> 1.2.3.255*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64 + 0x01020300,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0x010203FF,
			exp_end_sfx:   0,
		},
		{
			in_addr: "::ffff:1.2.3.0/120",
			/*1.2.3.0 -> 1.2.3.255*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64 + 0x01020300,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0x010203FF,
			exp_end_sfx:   0,
		},
		{
			in_addr: "::ffff:10.0.0.0/104",
			/*10.0.0.0 -> 10.255.255.255*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64 + 0x0A000000,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0x0AFFFFFF,
			exp_end_sfx:   0,
		},
		{
			in_addr: "::ffff:1.2.3.4/128",
			/*1.2.3.4*/
			exp_sz:        4,
			exp_start_ip:  -math.MaxInt64 + 0x01020304,
			exp_start_sfx: 0,
			exp_end_ip:    -math.MaxInt64 + 0x01020304,
			exp_end_sfx:   0,
		},
		/*errors*/
		{
			in_addr:   "xxx/24",
			exp_error: "invalid CIDR address",
		},
		{
			in_addr:   "xxx2",
			exp_error: "invalid ip address 'xxx2'",
		},
	}

	for idx, test := range tests {
		sz, start_ip, start_sfx, end_ip, end_sfx, err := Addr2Ints(test.in_addr)
		if err != nil && test.exp_error == "" {
			t.Fatalf("%d unexpected error : %s", idx, err)
		}

		if test.exp_error != "" {
			if !strings.Contains(err.Error(), test.exp_error) {
				t.Fatalf("%d unmatched error : %s != %s", idx, err, test.exp_error)
			}

			continue // we can skip this one
		}

		if sz != test.exp_sz {
			t.Fatalf("%d unexpected size %d != %d", idx, sz, test.exp_sz)
		}

		if start_ip != test.exp_start_ip {
			t.Fatalf("%d unexpected start_ip %d != %d", idx, start_ip, test.exp_start_ip)
		}

		if sz == 16 {
			if start_sfx != test.exp_start_sfx {
				t.Fatalf("%d unexpected start sfx %d != %d", idx, start_sfx, test.exp_start_sfx)
			}
		}

		if end_ip != test.exp_end_ip {
			t.Fatalf("%d unexpected end ip %d != %d", idx, end_ip, test.exp_end_ip)
		}

		if sz == 16 {
			if end_sfx != test.exp_end_sfx {
				t.Fatalf("%d unexpected end sfx %d != %d", idx, end_sfx, test.exp_end_sfx)
			}
		}
	}
}

func TestNetworkStarts(t *testing.T) {
	// include the boundaries of the int64 encoding
	for _, ip := range []string{
		"0.0.0.0", "1.2.3.4", "127.255.255.255", "128.0.0.0", "255.255.255.255",
		"0:0:0:0:1::", "2001:db8:1:2:3:4:5:6", "7fff:ffff:ffff:ffff::1", "8000::", "8000:0:0:1::",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		t.Run(ip, func(t *testing.T) {
			addr := netip.MustParseAddr(ip)

			size, start, _, _, _, err := Addr2Ints(ip)
			require.NoError(t, err)

			starts := NetworkStarts(size, start)

			var want []int64

			for bits := range addr.BitLen() + 1 {
				_, start, _, _, _, err := Addr2Ints(netip.PrefixFrom(addr, bits).Masked().String())
				require.NoError(t, err)

				want = append(want, start)
			}

			require.Subset(t, starts, want)
			require.Subset(t, want, starts)
		})
	}
}
