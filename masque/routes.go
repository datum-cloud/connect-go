// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"math/big"
	"net/netip"
	"sort"
)

// ipRange is one ROUTE_ADVERTISEMENT entry: an inclusive address range and
// the IP protocol it allows, 0 meaning every protocol.
type ipRange struct {
	start, end netip.Addr
	proto      uint8
}

// rangesToPrefixes turns inclusive address ranges into the smallest set of
// prefixes that covers each exactly. Ranges of another address family than
// IPv6, or with start after end, are skipped. The protocol is not kept: a
// route table cannot express it, and the provider enforces it anyway.
func rangesToPrefixes(ranges []ipRange) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ranges {
		if !r.start.Is6() || !r.end.Is6() || r.end.Less(r.start) {
			continue
		}
		out = append(out, splitRange(r.start, r.end)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return dedupe(out)
}

// splitRange covers [start, end] with aligned IPv6 prefixes, largest first.
func splitRange(start, end netip.Addr) []netip.Prefix {
	lo := new(big.Int).SetBytes(start.AsSlice())
	hi := new(big.Int).SetBytes(end.AsSlice())
	one := big.NewInt(1)
	var out []netip.Prefix
	for lo.Cmp(hi) <= 0 {
		// The largest block aligned at lo: as many host bits as lo has
		// trailing zeros, then shrunk until it ends at or before hi.
		hostBits := 128
		if lo.Sign() != 0 {
			hostBits = int(lo.TrailingZeroBits())
			if hostBits > 128 {
				hostBits = 128
			}
		}
		for hostBits > 0 {
			last := new(big.Int).Add(lo, new(big.Int).Sub(new(big.Int).Lsh(one, uint(hostBits)), one))
			if last.Cmp(hi) <= 0 {
				break
			}
			hostBits--
		}
		out = append(out, netip.PrefixFrom(addrFromInt(lo), 128-hostBits))
		lo.Add(lo, new(big.Int).Lsh(one, uint(hostBits)))
		if lo.BitLen() > 128 {
			break
		}
	}
	return out
}

func addrFromInt(v *big.Int) netip.Addr {
	var b [16]byte
	v.FillBytes(b[:])
	return netip.AddrFrom16(b)
}

// dedupe drops prefixes contained in an earlier one. in must be sorted by
// address, then by length.
func dedupe(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if len(out) > 0 && out[len(out)-1].Contains(p.Addr()) && out[len(out)-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}
