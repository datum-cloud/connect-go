// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"

	"golang.org/x/net/http2"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

// maxH2Packet is the largest inner packet the provider accepts in one
// DATAGRAM capsule over HTTP/2.
const maxH2Packet = 1500

// ipv6HeaderLen is the length of the fixed IPv6 header.
const ipv6HeaderLen = 40

// h2Carrier carries a tunnel's packets in DATAGRAM capsules on an HTTP/2
// Extended CONNECT request stream (RFC 8441, RFC 9297).
type h2Carrier struct {
	stream *h2Stream
	wbuf   []byte
}

func (c *h2Carrier) writeDatagram(pkt []byte) error {
	if len(pkt) > maxH2Packet {
		return errPacketTooBig
	}
	c.wbuf = appendDatagramCapsule(c.wbuf[:0], pkt)
	_, err := c.stream.Write(c.wbuf)
	return err
}

func (c *h2Carrier) close() error { return c.stream.Close() }

func dialH2(ctx context.Context, cfg Config, credential string) (Session, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancelDial()
	nc, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg.tlsConfig(http2.NextProtoTLS)}).
		DialContext(dialCtx, "tcp", cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("masque: TLS dial %s: %w", cfg.Endpoint, err)
	}
	tc := nc.(*tls.Conn)
	if p := tc.ConnectionState().NegotiatedProtocol; p != http2.NextProtoTLS {
		_ = tc.Close()
		return nil, fmt.Errorf("masque: provider negotiated ALPN %q, want h2", p)
	}
	// The stream is spoken directly over HTTP/2 frames; see h2Stream for
	// why net/http can't send this request.
	stream, status, rspHeader, err := openH2Stream(dialCtx, tc, "connect-ip", cfg.Authority, templatePath,
		cfg.requestHeader(credential), defaultH2Timing)
	if err != nil {
		return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/2: %w", err)
	}
	if stream == nil {
		return nil, newStatusError(HTTPH2, status, rspHeader)
	}

	// The session lives as long as ctx, as an HTTP request would.
	t := newTunnel(ctx, HTTPH2, &h2Carrier{stream: stream}, cfg.AssignmentPolicy)
	go t.readCapsules(newCapsuleReader(stream))
	if err := t.awaitNetwork(ctx); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

// packetTooBig builds an ICMPv6 Packet Too Big (RFC 4443, section 3.2) for
// the IPv6 packet b, from b's destination back to its source, reporting
// InnerMTU and quoting as much of b as fits in InnerMTU bytes. It returns
// nil if the message can't be built; the packet is dropped either way.
func packetTooBig(b []byte) []byte {
	const quote = InnerMTU - ipv6HeaderLen - 8 // the IPv6 and ICMPv6 headers
	src, dst := b[24:40], b[8:24]
	msg := icmp.Message{
		Type: ipv6.ICMPTypePacketTooBig,
		Body: &icmp.PacketTooBig{MTU: InnerMTU, Data: b[:min(len(b), quote)]},
	}
	body, err := msg.Marshal(icmp.IPv6PseudoHeader(src, dst))
	if err != nil {
		return nil
	}
	pkt := make([]byte, ipv6HeaderLen, ipv6HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6] = 58 // ICMPv6
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], src)
	copy(pkt[24:40], dst)
	return append(pkt, body...)
}
