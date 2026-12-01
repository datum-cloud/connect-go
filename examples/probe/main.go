// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Probe is an example of using one MASQUE session directly, without a
// connect.Client or a TUN interface. It opens a CONNECT-IP session with
// masque.Dial on each transport, prints what the provider assigned, sends
// ICMPv6 echo requests through the tunnel to a gVPC address with
// Session.WritePacket, and counts the replies from Session.ReadPacket.
//
// It needs no privileges, so it is the quickest check of a provider and a
// credential:
//
//	go run ./examples/probe -authority 192.0.2.10 -vpc ns/net -to fd20::1
//
// It exits 0 when every transport it tried got at least one reply.
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/examples/internal/cli"
	"go.datum.net/connect-go/masque"
)

func main() {
	var f cli.Flags
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	f.Register(fs)
	to := fs.String("to", os.Getenv("MASQUE_PROBE_TO"), "gVPC IPv6 address to ping ($MASQUE_PROBE_TO)")
	count := fs.Int("count", 5, "echo requests per transport")
	interval := fs.Duration("interval", 200*time.Millisecond, "time between echo requests")
	_ = fs.Parse(os.Args[1:])

	dst, err := netip.ParseAddr(*to)
	if err != nil || !dst.Is6() {
		fmt.Fprintln(os.Stderr, "probe: -to must be an IPv6 address")
		os.Exit(2)
	}
	s, err := f.Settings()
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(2)
	}
	cfg, src := s.Masque, s.Credential

	transports := []masque.Transport{masque.TransportH3, masque.TransportH2}
	if t := masque.Transport(strings.ToLower(f.Transport)); t == masque.TransportH3 || t == masque.TransportH2 {
		transports = []masque.Transport{t}
	}

	ok := true
	for _, t := range transports {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second+time.Duration(*count)**interval)
		cred, err := src.Credential(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "probe:", err)
			cancel()
			os.Exit(2)
		}
		token, isToken := cred.(connect.BearerToken)
		if !isToken {
			fmt.Fprintf(os.Stderr, "probe: need a bearer token, got %T\n", cred)
			cancel()
			os.Exit(2)
		}
		replies, err := probe(ctx, cfg, t, string(token), dst, *count, *interval)
		cancel()
		if err != nil {
			fmt.Printf("%s: %v\n", t, err)
			ok = false
			continue
		}
		fmt.Printf("%s: %d of %d echo replies from %s\n", t, replies, *count, dst)
		if replies == 0 {
			ok = false
		}
	}
	if !ok {
		os.Exit(1)
	}
}

func probe(ctx context.Context, cfg masque.Config, t masque.Transport, cred string,
	dst netip.Addr, count int, interval time.Duration) (int, error) {
	sess, err := masque.Dial(ctx, cfg, t, cred)
	if err != nil {
		return 0, err
	}
	defer sess.Close()
	nw := sess.Network()
	fmt.Printf("%s: connected, %s\n", t, nw)

	id := os.Getpid() & 0xffff
	replies := make(chan int, count)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := sess.ReadPacket(buf)
			if err != nil {
				return
			}
			if seq, ok := echoReply(buf[:n], id); ok {
				replies <- seq
			}
		}
	}()

	for seq := 1; seq <= count; seq++ {
		pkt, err := echoRequest(nw.Address, dst, id, seq)
		if err != nil {
			return 0, err
		}
		if _, err := sess.WritePacket(pkt); err != nil {
			return 0, fmt.Errorf("send: %w", err)
		}
		time.Sleep(interval)
	}

	got := map[int]bool{}
	deadline := time.After(2 * time.Second)
	for len(got) < count {
		select {
		case seq := <-replies:
			got[seq] = true
		case <-deadline:
			return len(got), nil
		case <-ctx.Done():
			return len(got), nil
		}
	}
	return len(got), nil
}

// echoRequest builds an IPv6 packet holding an ICMPv6 echo request.
func echoRequest(src, dst netip.Addr, id, seq int) ([]byte, error) {
	msg := icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("probe")},
	}
	body, err := msg.Marshal(icmp.IPv6PseudoHeader(src.AsSlice(), dst.AsSlice()))
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, ipv6.HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6] = 58 // ICMPv6
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())
	copy(pkt[40:], body)
	return pkt, nil
}

// echoReply reports the sequence number of an ICMPv6 echo reply with the
// given identifier.
func echoReply(pkt []byte, id int) (int, bool) {
	if len(pkt) < ipv6.HeaderLen+8 || pkt[0]>>4 != 6 || pkt[6] != 58 {
		return 0, false
	}
	msg, err := icmp.ParseMessage(58, pkt[ipv6.HeaderLen:])
	if err != nil || msg.Type != ipv6.ICMPTypeEchoReply {
		return 0, false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok || echo.ID != id {
		return 0, false
	}
	return echo.Seq, true
}
