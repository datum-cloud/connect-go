// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masquetest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

// http2XConnect is the GODEBUG setting that enables HTTP/2 Extended
// CONNECT in Go's HTTP/2 servers. They read it once, at process start.
const http2XConnect = "http2xconnect=1"

// Main runs m with GODEBUG=http2xconnect=1, which the provider's HTTP/2
// side needs. When the process didn't start with it, Main runs the test
// binary again with it set and exits with that run's status. Call it from
// TestMain:
//
//	func TestMain(m *testing.M) { masquetest.Main(m) }
func Main(m *testing.M) {
	debug := os.Getenv("GODEBUG")
	if strings.Contains(debug, http2XConnect) {
		os.Exit(m.Run())
	}
	if debug != "" {
		debug += ","
	}
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd.Env = append(os.Environ(), "GODEBUG="+debug+http2XConnect)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		os.Exit(exit.ExitCode())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "masquetest:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// EchoResponder answers ICMPv6 echo requests with echo replies and ignores
// every other packet.
func EchoResponder(pkt []byte) [][]byte {
	if len(pkt) < ipv6.HeaderLen+8 || pkt[0]>>4 != 6 || pkt[6] != 58 {
		return nil
	}
	msg, err := icmp.ParseMessage(58, pkt[ipv6.HeaderLen:])
	if err != nil || msg.Type != ipv6.ICMPTypeEchoRequest {
		return nil
	}
	src := netip.AddrFrom16([16]byte(pkt[24:40])) // the request's destination
	dst := netip.AddrFrom16([16]byte(pkt[8:24]))
	reply, err := icmpPacket(src, dst, &icmp.Message{Type: ipv6.ICMPTypeEchoReply, Body: msg.Body})
	if err != nil {
		return nil
	}
	return [][]byte{reply}
}

// EchoRequest builds an IPv6 packet holding an ICMPv6 echo request.
func EchoRequest(src, dst netip.Addr, id, seq int) []byte {
	pkt, err := icmpPacket(src, dst, &icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("masquetest")},
	})
	if err != nil {
		panic(err) // only a malformed message fails, and this one is fixed
	}
	return pkt
}

// EchoReply reports the sequence number of pkt when it is an ICMPv6 echo
// reply with identifier id.
func EchoReply(pkt []byte, id int) (seq int, ok bool) {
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

func icmpPacket(src, dst netip.Addr, msg *icmp.Message) ([]byte, error) {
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

// Device is a connect.Device backed by channels instead of a TUN
// interface, for tests: Send plays the host sending a packet into the
// tunnel, and Receive returns a packet the tunnel delivered.
type Device struct {
	fromHost chan []byte
	toHost   chan []byte
	closed   chan struct{}
	once     sync.Once
}

var _ connect.Device = (*Device)(nil)

// NewDevice returns a Device. It holds up to 256 delivered packets that
// nobody received yet and drops the rest.
func NewDevice() *Device {
	return &Device{
		fromHost: make(chan []byte, 256),
		toHost:   make(chan []byte, 256),
		closed:   make(chan struct{}),
	}
}

// Send hands pkt to the tunnel as if the host had sent it.
func (d *Device) Send(pkt []byte) { d.fromHost <- append([]byte(nil), pkt...) }

// Receive returns the next packet the tunnel delivered, or ctx's error.
func (d *Device) Receive(ctx context.Context) ([]byte, error) {
	select {
	case p := <-d.toHost:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Read implements connect.Device.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-d.fromHost:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

// Write implements connect.Device.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		select {
		case d.toHost <- append([]byte(nil), b[offset:]...):
		default: // nobody is receiving; drop, as a full TUN queue would
		}
	}
	return len(bufs), nil
}

// File implements connect.Device. A Device has no file.
func (d *Device) File() *os.File { return nil }

// MTU implements connect.Device.
func (d *Device) MTU() (int, error) { return 1280, nil }

// Name implements connect.Device.
func (d *Device) Name() (string, error) { return "masquetest0", nil }

// Events implements connect.Device. A Device sends no events.
func (d *Device) Events() <-chan wgtun.Event { return nil }

// Close implements connect.Device.
func (d *Device) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// BatchSize implements connect.Device.
func (d *Device) BatchSize() int { return 1 }
