// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netstack_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque/masquetest"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/netstack"
)

func TestMain(m *testing.M) { masquetest.Main(m) }

// Documentation addresses: the client's assignment, the VPC's routes and a
// workload in them.
var (
	clientPrefix = netip.MustParsePrefix("2001:db8:1::/96")
	vpcRoutes    = []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::/48")}
	workload     = netip.MustParseAddr("2001:db8:ff::10")
)

// workloadName is the name the peer's DNS server answers with workload.
const workloadName = "echo.example."

// harness runs one Client over a netstack Device, applying the network of
// every Up and Fallback event to it, as an application does.
type harness struct {
	client *connect.Client
	cancel context.CancelFunc
	done   chan error

	mu        sync.Mutex
	events    []connect.Event
	applyErrs []error
	notify    chan struct{}
}

func start(t *testing.T, p *masquetest.Provider, dev *netstack.Device) *harness {
	t.Helper()
	client, err := connect.New(connect.Config{
		MASQUE:     p.Config(),
		Credential: credential.Static(p.Token()),
		Backoff:    connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{client: client, cancel: cancel, done: make(chan error, 1), notify: make(chan struct{}, 1)}
	go func() {
		for {
			select {
			case ev := <-client.Events():
				var err error
				if ev.State == connect.StateUp || ev.State == connect.StateFallback {
					err = dev.Apply(ev.Network)
				}
				h.mu.Lock()
				h.events = append(h.events, ev)
				if err != nil {
					h.applyErrs = append(h.applyErrs, err)
				}
				h.mu.Unlock()
				select {
				case h.notify <- struct{}{}:
				default:
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { h.done <- client.Run(ctx, dev) }()
	t.Cleanup(func() {
		h.stop(t)
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, err := range h.applyErrs {
			t.Errorf("Apply: %v", err)
		}
	})
	return h
}

// stop stops the client and waits for Run to return. It returns Run's
// result.
func (h *harness) stop(t *testing.T) error {
	t.Helper()
	h.cancel()
	var err error
	select {
	case err = <-h.done:
		h.done <- err // for a later stop
	case <-time.After(2 * time.Second):
		t.Fatal("Run didn't return promptly after the client was stopped")
	}
	return err
}

// wait returns the first event since index from that matches, once the
// harness has applied it, and the index after it.
func (h *harness) wait(t *testing.T, from int, match func(connect.Event) bool) (connect.Event, int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		h.mu.Lock()
		for i := from; i < len(h.events); i++ {
			if match(h.events[i]) {
				ev := h.events[i]
				h.mu.Unlock()
				return ev, i + 1
			}
		}
		h.mu.Unlock()
		select {
		case <-h.notify:
		case <-deadline:
			t.Fatal("no matching event")
		}
	}
}

func isState(s connect.State) func(connect.Event) bool {
	return func(ev connect.Event) bool { return ev.State == s }
}

// isUp matches an Up or a Fallback event: the tunnel forwards on either
// path, and a slow host can miss HTTP/3's dial timeout and use HTTP/2.
func isUp(ev connect.Event) bool {
	return ev.State == connect.StateUp || ev.State == connect.StateFallback
}

func newDevice(t *testing.T, opts netstack.Options) *netstack.Device {
	t.Helper()
	dev, err := netstack.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	return dev
}

func timeout(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// newProvider starts a provider that assigns clientPrefix and advertises
// vpcRoutes, with handler answering the client's packets.
func newProvider(t *testing.T, handler func([]byte) [][]byte) *masquetest.Provider {
	t.Helper()
	return masquetest.New(t, masquetest.Options{Prefix: clientPrefix, Routes: vpcRoutes, Handler: handler})
}

// newProviderOpts is newProvider with the rest of opts.
func newProviderOpts(t *testing.T, handler func([]byte) [][]byte, opts masquetest.Options) *masquetest.Provider {
	t.Helper()
	opts.Prefix, opts.Routes, opts.Handler = clientPrefix, vpcRoutes, handler
	return masquetest.New(t, opts)
}

// peer is a workload in the VPC: a second netstack Device on the provider
// side at the workload address. It serves a TCP echo on port 7 and DNS
// on port 53, answering workloadName with its own address.
type peer struct {
	dev *netstack.Device
	p   *masquetest.Provider
}

// newPeer starts a provider whose VPC holds a peer, and the peer. opts
// sets the provider's other options.
func newPeer(t *testing.T, opts ...masquetest.Options) *peer {
	t.Helper()
	var o masquetest.Options
	if len(opts) > 0 {
		o = opts[0]
	}
	dev := newDevice(t, netstack.Options{})
	if err := dev.Apply(connect.Network{Address: workload, Routes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}); err != nil {
		t.Fatal(err)
	}
	pr := &peer{dev: dev}
	pr.p = newProviderOpts(t, func(pkt []byte) [][]byte {
		_, _ = dev.Write([][]byte{pkt}, 0)
		return nil
	}, o)

	// Send what the peer's stack sends to the client of the open session.
	ctx, cancel := context.WithCancel(context.Background())
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		buf := make([]byte, 65535)
		sizes := []int{0}
		for {
			if _, err := dev.ReadContext(ctx, [][]byte{buf}, sizes, 0); err != nil {
				return
			}
			_ = pr.p.SendPacket(buf[:sizes[0]]) // dropped with no session, as on a real path
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-pumped
	})

	ln, err := dev.ListenTCP(netip.AddrPortFrom(workload, 7))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	dns, err := dev.ListenUDP(netip.AddrPortFrom(workload, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Close() })
	go serveDNS(dns)
	return pr
}

// serveDNS answers AAAA queries for workloadName with workload, any other
// query for that name with no records, and every other name with NXDOMAIN.
func serveDNS(c net.PacketConn) {
	buf := make([]byte, 512)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
			continue
		}
		question := q.Questions[0]
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true, RecursionDesired: q.RecursionDesired},
			Questions: q.Questions,
		}
		switch {
		case question.Name.String() != workloadName:
			resp.RCode = dnsmessage.RCodeNameError
		case question.Type == dnsmessage.TypeAAAA:
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AAAAResource{AAAA: workload.As16()},
			}}
		}
		out, err := resp.Pack()
		if err != nil {
			continue
		}
		_, _ = c.WriteTo(out, from)
	}
}

// echo sends msg over c and checks that it comes back.
func echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got != msg+"\n" {
		t.Fatalf("echo = %q, want %q", got, msg+"\n")
	}
}

func TestPingThroughSession(t *testing.T) {
	p := newProvider(t, nil) // the default EchoResponder
	dev := newDevice(t, netstack.Options{})
	h := start(t, p, dev)

	up, _ := h.wait(t, 0, isUp)
	if !clientPrefix.Contains(up.Network.Address) {
		t.Fatalf("assigned address %s is outside %s", up.Network.Address, clientPrefix)
	}
	if nw, ok := dev.Network(); !ok || nw.Address != up.Network.Address {
		t.Fatalf("Network() = %v, %v; want the applied %v", nw, ok, up.Network)
	}
	if _, err := dev.Ping(timeout(t), workload); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if s := h.client.Stats(); s.PacketsOut == 0 || s.PacketsIn == 0 {
		t.Errorf("Stats = %+v, want traffic both ways", s)
	}
}

func TestTCPThroughSession(t *testing.T) {
	pr := newPeer(t)
	dev := newDevice(t, netstack.Options{})
	start(t, pr.p, dev)

	// The dial waits for the network the harness applies.
	c, err := dev.DialContext(timeout(t), "tcp", netip.AddrPortFrom(workload, 7).String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	echo(t, c, "hello through the tunnel")
	if got := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr(); !clientPrefix.Contains(got) {
		t.Errorf("local address %s is outside the assignment %s", got, clientPrefix)
	}
}

func TestTCPThroughSessionOverHTTP2(t *testing.T) {
	pr := newPeer(t, masquetest.Options{DisableHTTP3: true})
	dev := newDevice(t, netstack.Options{})
	h := start(t, pr.p, dev)

	h.wait(t, 0, isState(connect.StateFallback))
	c, err := dev.DialContext(timeout(t), "tcp", netip.AddrPortFrom(workload, 7).String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	echo(t, c, "hello over HTTP/2")
}

func TestDialByNameThroughSession(t *testing.T) {
	pr := newPeer(t)
	dev := newDevice(t, netstack.Options{DNSServers: []netip.Addr{workload}})
	h := start(t, pr.p, dev)

	// A DNS lookup sends immediately. Wait for the session before it sends.
	h.wait(t, 0, isUp)
	ctx := timeout(t)
	addrs, err := dev.Resolver().LookupNetIP(ctx, "ip6", workloadName)
	if err != nil {
		t.Fatalf("LookupNetIP: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != workload {
		t.Fatalf("LookupNetIP = %v, want [%s]", addrs, workload)
	}
	c, err := dev.DialContext(ctx, "tcp", net.JoinHostPort(workloadName, "7"))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	echo(t, c, "hello by name")
}

func TestUDPThroughSession(t *testing.T) {
	pr := newPeer(t)
	dev := newDevice(t, netstack.Options{})
	start(t, pr.p, dev)

	// The peer's DNS server answers over UDP.
	c, err := dev.DialContext(timeout(t), "udp", netip.AddrPortFrom(workload, 53).String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	name := dnsmessage.MustNewName(workloadName)
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
	}
	out, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(out); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if resp.ID != 42 || len(resp.Answers) != 1 {
		t.Fatalf("response = %+v, want one answer to query 42", resp)
	}
}

func TestConnectionSurvivesReconnect(t *testing.T) {
	pr := newPeer(t)
	dev := newDevice(t, netstack.Options{})
	h := start(t, pr.p, dev)

	up, next := h.wait(t, 0, isUp)
	c, err := dev.DialContext(timeout(t), "tcp", netip.AddrPortFrom(workload, 7).String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	echo(t, c, "before")

	pr.p.EndSession()
	_, next = h.wait(t, next, isState(connect.StateDown))
	again, _ := h.wait(t, next, isUp)
	if again.Network.Address != up.Network.Address {
		t.Fatalf("reconnected with %s, want the same address %s", again.Network.Address, up.Network.Address)
	}
	echo(t, c, "after")
}

func TestReassignmentMovesAddress(t *testing.T) {
	p := newProvider(t, nil)
	dev := newDevice(t, netstack.Options{})
	h := start(t, p, dev)

	up, next := h.wait(t, 0, isUp)
	moved := netip.MustParsePrefix("2001:db8:2::/96")
	if err := p.Assign(moved); err != nil {
		t.Fatal(err)
	}
	h.wait(t, next, func(ev connect.Event) bool {
		return isUp(ev) && moved.Contains(ev.Network.Address)
	})
	nw, ok := dev.Network()
	if !ok || !moved.Contains(nw.Address) || nw.Address == up.Network.Address {
		t.Fatalf("Network() = %v, %v; want an address in %s", nw, ok, moved)
	}
	if _, err := dev.Ping(timeout(t), workload); err != nil {
		t.Fatalf("Ping from the new address: %v", err)
	}
}

func TestReassignmentEndsConnectionsOnOldAddress(t *testing.T) {
	pr := newPeer(t)
	dev := newDevice(t, netstack.Options{})
	h := start(t, pr.p, dev)

	_, next := h.wait(t, 0, isUp)
	c, err := dev.DialContext(timeout(t), "tcp", netip.AddrPortFrom(workload, 7).String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	echo(t, c, "before")

	moved := netip.MustParsePrefix("2001:db8:2::/96")
	if err := pr.p.Assign(moved); err != nil {
		t.Fatal(err)
	}
	h.wait(t, next, func(ev connect.Event) bool {
		return isUp(ev) && moved.Contains(ev.Network.Address)
	})
	// The connection fails at once; a deadline error would mean it hung.
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = c.Read(make([]byte, 16))
	if err == nil {
		t.Fatal("Read on a connection from the old address succeeded")
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatalf("Read on a connection from the old address = %v, want it aborted rather than hung", err)
	}

	// A new connection uses the new address.
	c2, err := dev.DialContext(timeout(t), "tcp", netip.AddrPortFrom(workload, 7).String())
	if err != nil {
		t.Fatalf("DialContext after the move: %v", err)
	}
	defer c2.Close()
	echo(t, c2, "after")
	if got := c2.LocalAddr().(*net.TCPAddr).AddrPort().Addr(); !moved.Contains(got) {
		t.Errorf("new connection's local address %s is outside %s", got, moved)
	}
}

func TestStoppedClientLeavesDeviceUsable(t *testing.T) {
	p := newProvider(t, nil)
	dev := newDevice(t, netstack.Options{})
	first := start(t, p, dev)
	first.wait(t, 0, isUp)
	if _, err := dev.Ping(timeout(t), workload); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	// Run returns promptly: the driver's read of the device ends with it.
	if err := first.stop(t); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}

	second := start(t, p, dev)
	second.wait(t, 0, isUp)
	if _, err := dev.Ping(timeout(t), workload); err != nil {
		t.Fatalf("Ping with the second client: %v", err)
	}
}

func TestDialWaitsForNetwork(t *testing.T) {
	dev := newDevice(t, netstack.Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := dev.DialContext(ctx, "tcp", netip.AddrPortFrom(workload, 7).String())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialContext before Apply = %v, want it to wait until ctx ends", err)
	}
	if _, err := dev.Ping(ctx, workload); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Ping before Apply = %v, want it to wait until ctx ends", err)
	}
}

func TestApplyChecksPolicy(t *testing.T) {
	dev := newDevice(t, netstack.Options{Policy: &netconfig.RoutePolicy{
		AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		AllowedPrefixes:        vpcRoutes,
	}})
	addr := clientPrefix.Addr().Next()
	for name, nw := range map[string]connect.Network{
		"address outside":   {Prefix: netip.MustParsePrefix("2001:db8:9::/96"), Address: netip.MustParseAddr("2001:db8:9::1")},
		"route outside":     {Prefix: clientPrefix, Address: addr, Routes: []netip.Prefix{netip.MustParsePrefix("2001:db8:9::/48")}},
		"default route":     {Prefix: clientPrefix, Address: addr, Routes: []netip.Prefix{netip.MustParsePrefix("::/0")}},
		"MTU below minimum": {Prefix: clientPrefix, Address: addr, MTU: 1000},
	} {
		if err := dev.Apply(nw); err == nil {
			t.Errorf("%s: Apply(%v) = nil, want the policy to refuse it", name, nw)
		}
	}
	if nw, ok := dev.Network(); ok {
		t.Fatalf("Network() = %v after refused Applies, want none", nw)
	}
	ok := connect.Network{Prefix: clientPrefix, Address: addr, Routes: vpcRoutes, MTU: 1400}
	if err := dev.Apply(ok); err != nil {
		t.Fatalf("Apply(%v) = %v", ok, err)
	}
	if mtu, _ := dev.MTU(); mtu != 1400 {
		t.Errorf("MTU() = %d after applying 1400", mtu)
	}
}

func TestNewChecksOptions(t *testing.T) {
	for name, opts := range map[string]netstack.Options{
		"MTU too small":   {MTU: 576},
		"MTU too large":   {MTU: 70000},
		"IPv4 DNS server": {DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
	} {
		if dev, err := netstack.New(opts); err == nil {
			dev.Close()
			t.Errorf("%s: New(%+v) = nil error", name, opts)
		}
	}
}

func TestDialRejectsIPv4(t *testing.T) {
	dev := newDevice(t, netstack.Options{})
	if _, err := dev.DialContext(t.Context(), "tcp", "192.0.2.10:7"); err == nil {
		t.Error("DialContext to an IPv4 address = nil error")
	}
	if _, err := dev.DialContext(t.Context(), "tcp4", "[2001:db8:ff::10]:7"); err == nil {
		t.Error(`DialContext on "tcp4" = nil error`)
	}
	if _, err := dev.DialContext(t.Context(), "tcp", "echo.example:7"); err == nil {
		t.Error("DialContext by name without DNS servers = nil error")
	}
}

func TestCloseEndsRead(t *testing.T) {
	dev, err := netstack.New(netstack.Options{})
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := dev.ReadContext(context.Background(), [][]byte{make([]byte, 1500)}, []int{0}, 0)
		read <- err
	}()
	time.Sleep(10 * time.Millisecond)
	dev.Close()
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("ReadContext after Close = %v, want os.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close didn't end a blocked ReadContext")
	}
	if _, err := dev.Write([][]byte{{0x60}}, 0); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write after Close = %v, want os.ErrClosed", err)
	}
	if err := dev.Apply(connect.Network{Address: workload}); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Apply after Close = %v, want os.ErrClosed", err)
	}
}

func TestReadContextEndsWithContext(t *testing.T) {
	dev := newDevice(t, netstack.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	read := make(chan error, 1)
	go func() {
		_, err := dev.ReadContext(ctx, [][]byte{make([]byte, 1500)}, []int{0}, 0)
		read <- err
	}()
	cancel()
	select {
	case err := <-read:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("ReadContext = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadContext didn't return when its context ended")
	}
}
