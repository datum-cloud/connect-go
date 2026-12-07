// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masquetest

import (
	"bufio"
	"io"
	"net/netip"

	"github.com/quic-go/quic-go/quicvarint"
)

// Capsule types the HTTP/2 side sends and reads: DATAGRAM (RFC 9297),
// ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT (RFC 9484). This is a separate,
// server-side encoding from the client's, so a test catches a mismatch
// between the two.
const (
	capsuleDatagram           = 0x00
	capsuleAddressAssign      = 0x01
	capsuleRouteAdvertisement = 0x03
	// capsuleSessionEnd is the contract's SESSION_END, an 8-byte
	// variable-length integer.
	capsuleSessionEnd = 0x67616c02
)

func capsule(typ uint64, value []byte) []byte {
	b := quicvarint.Append(nil, typ)
	b = quicvarint.Append(b, uint64(len(value)))
	return append(b, value...)
}

// datagramCapsule carries pkt on context ID 0.
func datagramCapsule(pkt []byte) []byte {
	v := quicvarint.Append(nil, 0)
	return capsule(capsuleDatagram, append(v, pkt...))
}

// datagramPayload returns the packet in a DATAGRAM capsule's value, if it is
// on context ID 0.
func datagramPayload(v []byte) ([]byte, bool) {
	id, n, err := quicvarint.Parse(v)
	if err != nil || id != 0 {
		return nil, false
	}
	return v[n:], true
}

// addressAssignCapsule assigns p with request ID 0.
func addressAssignCapsule(p netip.Prefix) []byte {
	v := quicvarint.Append(nil, 0)
	v = appendVersionedAddr(v, p.Masked().Addr())
	v = append(v, byte(p.Bits()))
	return capsule(capsuleAddressAssign, v)
}

// routeAdvertisementCapsule advertises every prefix in routes, for every
// IP protocol.
func routeAdvertisementCapsule(routes []netip.Prefix) []byte {
	var v []byte
	for _, rt := range routes {
		v = appendVersionedAddr(v, rt.Masked().Addr())
		v = append(v, lastAddr(rt).AsSlice()...)
		v = append(v, 0)
	}
	return capsule(capsuleRouteAdvertisement, v)
}

func appendVersionedAddr(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		return append(append(b, 4), a.AsSlice()...)
	}
	return append(append(b, 6), a.AsSlice()...)
}

// capsuleReader reads capsules from a request body.
type capsuleReader struct {
	r *bufio.Reader
}

func newCapsuleReader(r io.Reader) *capsuleReader {
	return &capsuleReader{r: bufio.NewReader(r)}
}

func (c *capsuleReader) next() (uint64, []byte, error) {
	typ, err := quicvarint.Read(c.r)
	if err != nil {
		return 0, nil, err
	}
	n, err := quicvarint.Read(c.r)
	if err != nil {
		return 0, nil, err
	}
	v := make([]byte, n)
	if _, err := io.ReadFull(c.r, v); err != nil {
		return 0, nil, err
	}
	return typ, v, nil
}
