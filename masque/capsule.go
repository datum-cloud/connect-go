// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/quic-go/quic-go/quicvarint"
)

// Capsule types a session uses: DATAGRAM from RFC 9297 section 3.5 (HTTP/2
// only; HTTP/3 sends datagrams as QUIC DATAGRAM frames), ADDRESS_ASSIGN and
// ROUTE_ADVERTISEMENT from RFC 9484 section 4.7, and the contract's own
// SESSION_END. Datum's types are larger than 0x3fffffff, so they travel as
// 8-byte variable-length integers.
const (
	capsuleDatagram           = 0x00
	capsuleAddressAssign      = 0x01
	capsuleRouteAdvertisement = 0x03
	capsuleSessionEnd         = 0x67616c02
)

// maxCapsuleValue bounds a capsule value read into memory: the contract's
// 64 KiB. A larger capsule, of any type, is malformed.
const maxCapsuleValue = 64 * 1024

// errMalformedCapsule ends a session on a capsule that can't be parsed or
// is larger than maxCapsuleValue.
var errMalformedCapsule = errors.New("masque: malformed capsule")

// capsuleReader reads capsules from a stream: Type (i), Length (i), Value.
type capsuleReader struct {
	r *bufio.Reader
}

func newCapsuleReader(r io.Reader) *capsuleReader {
	return &capsuleReader{r: bufio.NewReaderSize(r, 64*1024)}
}

// next returns the next capsule's type and value. A capsule longer than
// maxCapsuleValue fails with errMalformedCapsule before its value is read.
func (c *capsuleReader) next() (uint64, []byte, error) {
	typ, err := quicvarint.Read(c.r)
	if err != nil {
		return 0, nil, err
	}
	length, err := quicvarint.Read(c.r)
	if err != nil {
		return 0, nil, eofIsUnexpected(err)
	}
	if length > maxCapsuleValue {
		return 0, nil, fmt.Errorf("%w: type %#x is %d bytes, over %d", errMalformedCapsule, typ, length, maxCapsuleValue)
	}
	v := make([]byte, length)
	if _, err := io.ReadFull(c.r, v); err != nil {
		return 0, nil, eofIsUnexpected(err)
	}
	return typ, v, nil
}

func eofIsUnexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// appendDatagramCapsule appends a DATAGRAM capsule carrying an IP packet on
// context ID 0.
func appendDatagramCapsule(b, packet []byte) []byte {
	b = quicvarint.Append(b, capsuleDatagram)
	b = quicvarint.Append(b, uint64(quicvarint.Len(0)+len(packet)))
	b = quicvarint.Append(b, 0)
	return append(b, packet...)
}

// parseDatagram splits an HTTP Datagram payload into its context ID and
// data.
func parseDatagram(v []byte) (uint64, []byte, error) {
	id, n, err := quicvarint.Parse(v)
	if err != nil {
		// An empty value gives io.EOF, which would read as a clean close.
		return 0, nil, fmt.Errorf("%w: DATAGRAM context ID: %w", errMalformedCapsule, eofIsUnexpected(err))
	}
	return id, v[n:], nil
}

// parseSessionEnd returns the reason in a SESSION_END value, which starts
// with one variable-length integer. Bytes after it are ignored, so a later
// version can add fields. An empty or truncated value gives no reason, 0.
func parseSessionEnd(v []byte) uint64 {
	reason, _, err := quicvarint.Parse(v)
	if err != nil {
		return 0
	}
	return reason
}

// parseAddressAssign parses an ADDRESS_ASSIGN value: a list of Request ID
// (i), IP Version (8), IP Address (32 or 128), IP Prefix Length (8).
func parseAddressAssign(v []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for len(v) > 0 {
		_, n, err := quicvarint.Parse(v)
		if err != nil {
			return nil, fmt.Errorf("ADDRESS_ASSIGN request ID: %w", err)
		}
		v = v[n:]
		addr, rest, err := parseVersionedAddr(v)
		if err != nil {
			return nil, fmt.Errorf("ADDRESS_ASSIGN: %w", err)
		}
		if len(rest) < 1 {
			return nil, errors.New("ADDRESS_ASSIGN: missing prefix length")
		}
		bits := int(rest[0])
		v = rest[1:]
		p := netip.PrefixFrom(addr, bits)
		if !p.IsValid() || p != p.Masked() {
			return nil, fmt.Errorf("ADDRESS_ASSIGN: invalid prefix %s/%d", addr, bits)
		}
		out = append(out, p)
	}
	return out, nil
}

// parseRouteAdvertisement parses a ROUTE_ADVERTISEMENT value: a list of IP
// Version (8), Start IP, End IP, IP Protocol (8).
func parseRouteAdvertisement(v []byte) ([]ipRange, error) {
	var out []ipRange
	for len(v) > 0 {
		if len(v) < 1 {
			break
		}
		version := v[0]
		start, rest, err := parseVersionedAddr(v)
		if err != nil {
			return nil, fmt.Errorf("ROUTE_ADVERTISEMENT start: %w", err)
		}
		end, rest, err := parseAddr(version, rest)
		if err != nil {
			return nil, fmt.Errorf("ROUTE_ADVERTISEMENT end: %w", err)
		}
		if len(rest) < 1 {
			return nil, errors.New("ROUTE_ADVERTISEMENT: missing IP protocol")
		}
		out = append(out, ipRange{start: start, end: end, proto: rest[0]})
		v = rest[1:]
	}
	return out, nil
}

func parseVersionedAddr(v []byte) (netip.Addr, []byte, error) {
	if len(v) < 1 {
		return netip.Addr{}, nil, errors.New("missing IP version")
	}
	return parseAddr(v[0], v[1:])
}

func parseAddr(version byte, v []byte) (netip.Addr, []byte, error) {
	switch version {
	case 4:
		if len(v) < 4 {
			return netip.Addr{}, nil, errors.New("short IPv4 address")
		}
		return netip.AddrFrom4([4]byte(v[:4])), v[4:], nil
	case 6:
		if len(v) < 16 {
			return netip.Addr{}, nil, errors.New("short IPv6 address")
		}
		return netip.AddrFrom16([16]byte(v[:16])), v[16:], nil
	default:
		return netip.Addr{}, nil, fmt.Errorf("unknown IP version %d", version)
	}
}
