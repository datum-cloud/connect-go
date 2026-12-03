// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// recordingProvider is a provider that answers echo requests and records
// the hop limit of each one it receives, by sequence number.
type recordingProvider struct {
	*masquetest.Provider

	mu   sync.Mutex
	hops map[int]byte
}

func newRecordingProvider(t *testing.T, opts masquetest.Options) *recordingProvider {
	rp := &recordingProvider{hops: map[int]byte{}}
	opts.Handler = func(pkt []byte) [][]byte {
		if seq, ok := echoRequestSeq(pkt); ok {
			rp.mu.Lock()
			rp.hops[seq] = pkt[7]
			rp.mu.Unlock()
		}
		return masquetest.EchoResponder(pkt)
	}
	rp.Provider = masquetest.New(t, opts)
	return rp
}

// hopLimit returns the hop limit echo request seq arrived with, and
// whether it arrived.
func (rp *recordingProvider) hopLimit(seq int) (byte, bool) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	h, ok := rp.hops[seq]
	return h, ok
}

func echoRequestSeq(pkt []byte) (int, bool) {
	if len(pkt) < ipv6.HeaderLen+8 || pkt[0]>>4 != 6 || pkt[6] != 58 {
		return 0, false
	}
	msg, err := icmp.ParseMessage(58, pkt[ipv6.HeaderLen:])
	if err != nil || msg.Type != ipv6.ICMPTypeEchoRequest {
		return 0, false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		return 0, false
	}
	return echo.Seq, true
}

// transports runs a client test on HTTP/3 and, with HTTP/3 blocked, on
// HTTP/2, which the client reports as a fallback.
var transports = []struct {
	name  string
	opts  masquetest.Options
	state connect.State
}{
	{"HTTP/3", masquetest.Options{}, connect.StateUp},
	{"HTTP/2", masquetest.Options{DisableHTTP3: true}, connect.StateFallback},
}

// TestHopLimitOverBothTransports covers MASQUE-15: the client decrements
// each packet's hop limit, and doesn't send one whose hop limit would reach
// zero.
func TestHopLimitOverBothTransports(t *testing.T) {
	for _, tt := range transports {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newRecordingProvider(t, tt.opts)
			cfg := p.Config()
			cfg.H3Retry = -1
			h := start(t, cfg, credential.Static(p.Token()))
			ev, _ := h.wait(t, 0, isState(tt.state))
			src := ev.Network.Address

			expiring := masquetest.EchoRequest(src, workload, 7, 1)
			expiring[7] = 1
			h.dev.Send(expiring)
			// The next packet is sent after the expiring one, so once its
			// reply is back the expiring one would have arrived too.
			h.ping(t, src, 2)

			if hop, ok := p.hopLimit(2); !ok || hop != 63 {
				t.Errorf("packet with hop limit 64 arrived with %d (arrived %v), want 63", hop, ok)
			}
			if hop, ok := p.hopLimit(1); ok {
				t.Errorf("packet with hop limit 1 reached the provider with hop limit %d, want it dropped", hop)
			}
			if got := h.client.Stats().Reconnects; got != 0 {
				t.Errorf("Reconnects = %d, want 0: dropping a packet must not end the session", got)
			}
		})
	}
}

// TestPacketTooBigOverBothTransports covers MASQUE-16: a packet larger
// than the path can carry isn't sent, and the device gets an ICMPv6 Packet
// Too Big reporting an MTU of 1280.
func TestPacketTooBigOverBothTransports(t *testing.T) {
	for _, tt := range transports {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newRecordingProvider(t, tt.opts)
			cfg := p.Config()
			cfg.H3Retry = -1
			h := start(t, cfg, credential.Static(p.Token()))
			ev, _ := h.wait(t, 0, isState(tt.state))
			src := ev.Network.Address

			// Larger than either path carries: a QUIC datagram on HTTP/3,
			// and the provider's 1500-byte limit on HTTP/2.
			big := oversizedEcho(t, src, workload, 1, 1600)
			h.dev.Send(big)

			ptb := h.receivePacketTooBig(t)
			if ptb.MTU != masque.InnerMTU {
				t.Errorf("Packet Too Big MTU = %d, want %d", ptb.MTU, masque.InnerMTU)
			}
			h.ping(t, src, 2)
			if _, ok := p.hopLimit(1); ok {
				t.Error("the oversized packet reached the provider")
			}
			if got := h.client.Stats().Reconnects; got != 0 {
				t.Errorf("Reconnects = %d, want 0: dropping a packet must not end the session", got)
			}
		})
	}
}

// oversizedEcho is an echo request of size bytes from src to dst.
func oversizedEcho(t *testing.T, src, dst netip.Addr, seq, size int) []byte {
	t.Helper()
	data := make([]byte, size-ipv6.HeaderLen-8)
	body, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: 7, Seq: seq, Data: data},
	}).Marshal(icmp.IPv6PseudoHeader(src.AsSlice(), dst.AsSlice()))
	if err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, ipv6.HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6] = 58
	pkt[7] = 64
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())
	copy(pkt[40:], body)
	return pkt
}

// receivePacketTooBig waits for an ICMPv6 Packet Too Big on the device.
func (h *harness) receivePacketTooBig(t *testing.T) *icmp.PacketTooBig {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		pkt, err := h.dev.Receive(ctx)
		if err != nil {
			t.Fatalf("no Packet Too Big: %v", err)
		}
		if len(pkt) < ipv6.HeaderLen+8 || pkt[0]>>4 != 6 || pkt[6] != 58 {
			continue
		}
		msg, err := icmp.ParseMessage(58, pkt[ipv6.HeaderLen:])
		if err != nil {
			continue
		}
		if ptb, ok := msg.Body.(*icmp.PacketTooBig); ok && msg.Type == ipv6.ICMPTypePacketTooBig {
			return ptb
		}
	}
}
