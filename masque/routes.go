// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"math/big"
	"net/netip"
	"sort"
)

// Bound both the input and the work done before deduplicating the result.
const maxRoutePrefixes = 1024

var errRouteBudget = errors.New("masque: route advertisement exceeds the route budget")

// ipRange is one ROUTE_ADVERTISEMENT entry: an inclusive address range and
// the IP protocol it allows, 0 meaning every protocol.
type ipRange struct {
	start, end netip.Addr
	proto      uint8
}

// rangesToPrefixes turns inclusive address ranges into the smallest set of
// prefixes that covers each exactly. Ranges outside native IPv6, or with
// start after end, are skipped. The protocol is not kept: a
// route table cannot express it, and the provider enforces it anyway.
func rangesToPrefixes(ranges []ipRange) ([]netip.Prefix, error) {
	if len(ranges) > maxRoutePrefixes {
		return nil, errRouteBudget
	}

	var out []netip.Prefix
	for _, r := range ranges {
		if !r.start.Is6() || r.start.Is4In6() || !r.end.Is6() || r.end.Is4In6() || r.end.Less(r.start) {
			continue
		}
		var err error
		out, err = appendRangePrefixes(out, r.start, r.end)
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return dedupe(out), nil
}

// appendRangePrefixes covers [start, end] with aligned IPv6 prefixes.
func appendRangePrefixes(out []netip.Prefix, start, end netip.Addr) ([]netip.Prefix, error) {
	lo := new(big.Int).SetBytes(start.AsSlice())
	hi := new(big.Int).SetBytes(end.AsSlice())
	one := big.NewInt(1)
	var remaining, step big.Int
	for lo.Cmp(hi) <= 0 {
		if len(out) == maxRoutePrefixes {
			return nil, errRouteBudget
		}

		// The prefix must be aligned at lo and fit inside the remaining range.
		remaining.Sub(hi, lo).Add(&remaining, one)
		hostBits := 128
		if lo.Sign() != 0 {
			hostBits = int(lo.TrailingZeroBits())
		}
		hostBits = min(hostBits, remaining.BitLen()-1)
		out = append(out, netip.PrefixFrom(addrFromInt(lo), 128-hostBits))
		lo.Add(lo, step.Lsh(one, uint(hostBits)))
	}
	return out, nil
}

func addrFromInt(v *big.Int) netip.Addr {
	var b [16]byte
	v.FillBytes(b[:])
	return netip.AddrFrom16(b)
}

// dedupe drops prefixes contained in an earlier one. in must be sorted by
// address, then by length.
func dedupe(in []netip.Prefix) []netip.Prefix {
	out := in[:0]
	for _, p := range in {
		if len(out) > 0 && out[len(out)-1].Contains(p.Addr()) && out[len(out)-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}
