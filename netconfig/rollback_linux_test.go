// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
)

const fakeIndex = 9

// fakeKernel is an in-memory tunnel interface and main routing table. It
// counts the calls that change state and fails the ones fail selects.
type fakeKernel struct {
	mtu     int
	up      bool
	ipv6Off bool
	addrs   []netlink.Addr
	routes  []netlink.Route

	calls int
	fail  func(call int) error
}

// fakeState is the state of a fakeKernel in a comparable form.
type fakeState struct {
	MTU     int
	Up      bool
	IPv6Off bool
	Addrs   []string
	Routes  []string
}

func (f *fakeKernel) state() fakeState {
	s := fakeState{MTU: f.mtu, Up: f.up, IPv6Off: f.ipv6Off}
	for _, a := range f.addrs {
		s.Addrs = append(s.Addrs, fmt.Sprintf("%s flags=%#x scope=%d", a.IPNet, a.Flags, a.Scope))
	}
	for _, r := range f.routes {
		s.Routes = append(s.Routes, routeKey(r))
	}
	slices.Sort(s.Addrs)
	slices.Sort(s.Routes)
	return s
}

func routeKey(r netlink.Route) string {
	return fmt.Sprintf("%s dev=%d proto=%d src=%s", routePrefix(r), r.LinkIndex, r.Protocol, r.Src)
}

func (f *fakeKernel) mutate() error {
	f.calls++
	if f.fail != nil {
		return f.fail(f.calls)
	}
	return nil
}

func (f *fakeKernel) linkByName(name string) (netlink.Link, error) {
	if name != "tun0" {
		return nil, fmt.Errorf("no interface %s", name)
	}
	attrs := netlink.LinkAttrs{Name: name, Index: fakeIndex, MTU: f.mtu}
	if f.up {
		attrs.Flags = net.FlagUp
	}
	return &netlink.Dummy{LinkAttrs: attrs}, nil
}

func (f *fakeKernel) routeList(int) ([]netlink.Route, error) { return slices.Clone(f.routes), nil }

func (f *fakeKernel) routeListFiltered(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	var out []netlink.Route
	for _, r := range f.routes {
		if r.LinkIndex == filter.LinkIndex && r.Protocol == filter.Protocol {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeKernel) addrList(netlink.Link, int) ([]netlink.Addr, error) {
	return slices.Clone(f.addrs), nil
}

func (f *fakeKernel) ipv6Disabled(string) (bool, error) { return f.ipv6Off, nil }

func (f *fakeKernel) setIPv6Disabled(_ string, disabled bool) error {
	if err := f.mutate(); err != nil {
		return err
	}
	f.ipv6Off = disabled
	return nil
}

func (f *fakeKernel) linkSetMTU(_ netlink.Link, mtu int) error {
	if err := f.mutate(); err != nil {
		return err
	}
	f.mtu = mtu
	return nil
}

func (f *fakeKernel) linkSetUp(netlink.Link) error { return f.setUp(true) }
func (f *fakeKernel) linkSetDown(netlink.Link) error {
	if err := f.setUp(false); err != nil {
		return err
	}
	// A kernel flushes an IPv6 link's addresses and routes when it goes down
	// (keep_addr_on_down is off by default).
	f.addrs = nil
	f.routes = slices.DeleteFunc(f.routes, func(r netlink.Route) bool { return r.LinkIndex == fakeIndex })
	return nil
}

func (f *fakeKernel) setUp(up bool) error {
	if err := f.mutate(); err != nil {
		return err
	}
	f.up = up
	return nil
}

func (f *fakeKernel) addrIndex(a *netlink.Addr) int {
	return slices.IndexFunc(f.addrs, func(b netlink.Addr) bool { return b.IP.Equal(a.IP) })
}

func (f *fakeKernel) addrReplace(_ netlink.Link, a *netlink.Addr) error {
	if err := f.mutate(); err != nil {
		return err
	}
	if i := f.addrIndex(a); i >= 0 {
		f.addrs[i] = *a
	} else {
		f.addrs = append(f.addrs, *a)
	}
	return nil
}

func (f *fakeKernel) addrAdd(_ netlink.Link, a *netlink.Addr) error {
	if err := f.mutate(); err != nil {
		return err
	}
	if f.addrIndex(a) >= 0 {
		return unix.EEXIST
	}
	f.addrs = append(f.addrs, *a)
	return nil
}

func (f *fakeKernel) addrDel(_ netlink.Link, a *netlink.Addr) error {
	if err := f.mutate(); err != nil {
		return err
	}
	i := f.addrIndex(a)
	if i < 0 {
		return unix.EADDRNOTAVAIL
	}
	f.addrs = slices.Delete(f.addrs, i, i+1)
	return nil
}

func (f *fakeKernel) routeIndex(r *netlink.Route) int {
	return slices.IndexFunc(f.routes, func(o netlink.Route) bool {
		return o.LinkIndex == r.LinkIndex && routePrefix(o) == routePrefix(*r)
	})
}

func (f *fakeKernel) routeAdd(r *netlink.Route) error {
	if err := f.mutate(); err != nil {
		return err
	}
	if r.LinkIndex == fakeIndex && !f.up {
		return unix.ENETDOWN // the kernel refuses routes on a down link
	}
	if f.routeIndex(r) >= 0 {
		return unix.EEXIST
	}
	f.routes = append(f.routes, *r)
	return nil
}

func (f *fakeKernel) routeDel(r *netlink.Route) error {
	if err := f.mutate(); err != nil {
		return err
	}
	i := f.routeIndex(r)
	if i < 0 {
		return unix.ESRCH
	}
	f.routes = slices.Delete(f.routes, i, i+1)
	return nil
}

func useFake(t *testing.T, f *fakeKernel) {
	t.Helper()
	prev := ops
	ops = f
	t.Cleanup(func() { ops = prev })
}

func ipNetOf(t *testing.T, s string) *net.IPNet {
	t.Helper()
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	return n
}

func fakeRoute(t *testing.T, dst string, index int, proto netlink.RouteProtocol, src string) netlink.Route {
	t.Helper()
	r := netlink.Route{
		LinkIndex: index, Dst: ipNetOf(t, dst), Family: netlink.FAMILY_V6,
		Protocol: proto, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Scope: netlink.SCOPE_LINK,
	}
	if src != "" {
		r.Src = net.ParseIP(src)
	}
	return r
}

var (
	rollbackPolicy = RoutePolicy{
		AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48")},
		AllowedPrefixes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20::/32"),
		},
	}
	netA = connect.Network{
		Address: netip.MustParseAddr("fd00:0:1::1:0:1"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48"), netip.MustParsePrefix("fd20:0:99::/64")},
		MTU:     1280,
	}
	netB = connect.Network{
		Address: netip.MustParseAddr("fd00:0:1::2:0:7"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48"), netip.MustParsePrefix("fd20:0:42::/64")},
		MTU:     1300,
	}
)

// fresh is an interface as a container runtime creates it: down, IPv6
// disabled and with no configuration, beside another link's route.
func fresh(t *testing.T) *fakeKernel {
	return &fakeKernel{
		mtu:     1500,
		ipv6Off: true,
		routes:  []netlink.Route{fakeRoute(t, "2001:db8:5::/48", fakeIndex+1, unix.RTPROT_STATIC, "")},
	}
}

// downWithAddrs is a down interface with IPv6 enabled that already holds
// addresses: a link-local one and an earlier global one.
func downWithAddrs(t *testing.T) *fakeKernel {
	return &fakeKernel{
		mtu: 1500,
		addrs: []netlink.Addr{
			{IPNet: ipNetOf(t, "fe80::1234/64"), Flags: unix.IFA_F_NODAD, Scope: unix.RT_SCOPE_LINK},
			{IPNet: ipNetOf(t, "2001:db8:9::1/64"), Scope: unix.RT_SCOPE_UNIVERSE},
		},
		routes: []netlink.Route{fakeRoute(t, "2001:db8:5::/48", fakeIndex+1, unix.RTPROT_STATIC, "")},
	}
}

// applied is an interface carrying netA, up, with configuration Apply
// does not own: a link-local address, a static route on the interface and
// a route on another link.
func applied(t *testing.T) *fakeKernel {
	src := netA.Address.String()
	return &fakeKernel{
		mtu: netA.MTU,
		up:  true,
		addrs: []netlink.Addr{
			{IPNet: ipNetOf(t, src+"/128"), Flags: unix.IFA_F_NODAD, Scope: unix.RT_SCOPE_UNIVERSE},
			{IPNet: ipNetOf(t, "fe80::1234/64"), Flags: unix.IFA_F_NODAD, Scope: unix.RT_SCOPE_LINK},
		},
		routes: []netlink.Route{
			fakeRoute(t, "fd00:0:1::/48", fakeIndex, routeProtocol, src),
			fakeRoute(t, "fd20:0:99::/64", fakeIndex, routeProtocol, src),
			fakeRoute(t, "fd20:0:77::/64", fakeIndex, unix.RTPROT_STATIC, ""),
			fakeRoute(t, "2001:db8:5::/48", fakeIndex+1, unix.RTPROT_STATIC, ""),
		},
	}
}

// TestApplyRollsBack fails each change Apply makes in turn and checks
// that the interface ends as it started and the step's error is returned.
func TestApplyRollsBack(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kernel  func(*testing.T) *fakeKernel
		nw      connect.Network
		changes int
	}{
		// IPv6, MTU, address, link up and two route adds.
		{"fresh interface", fresh, netA, 6},
		// MTU, address, link up, two route adds and the earlier address.
		{"down with addresses", downWithAddrs, netA, 6},
		// MTU, address, the kept route's delete and add, the new route, the
		// stale route and the stale address.
		{"replace network", applied, netB, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok := tc.kernel(t)
			useFake(t, ok)
			if err := ApplyWithPolicy("tun0", tc.nw, rollbackPolicy); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if ok.calls != tc.changes {
				t.Fatalf("Apply made %d changes, want %d", ok.calls, tc.changes)
			}

			for step := 1; step <= tc.changes; step++ {
				f := tc.kernel(t)
				before := f.state()
				injected := fmt.Errorf("injected failure of change %d", step)
				f.fail = func(call int) error {
					if call == step {
						return injected
					}
					return nil
				}
				useFake(t, f)
				err := ApplyWithPolicy("tun0", tc.nw, rollbackPolicy)
				if !errors.Is(err, injected) {
					t.Fatalf("change %d: Apply error = %v, want the injected failure", step, err)
				}
				if got := f.state(); !equalState(got, before) {
					t.Errorf("change %d failed: state after Apply\n%+v\nwant\n%+v", step, got, before)
				}
			}
		})
	}
}

// TestApplyRollbackContinues fails the last change and then the first undo,
// and checks that the other undos still run and both errors are returned.
func TestApplyRollbackContinues(t *testing.T) {
	f := applied(t)
	before := f.state()
	const changes = 7
	stepErr, undoErr := errors.New("step failed"), errors.New("undo failed")
	f.fail = func(call int) error {
		switch call {
		case changes:
			return stepErr // remove the stale address
		case changes + 1:
			return undoErr // restore the stale route
		}
		return nil
	}
	useFake(t, f)

	err := ApplyWithPolicy("tun0", netB, rollbackPolicy)
	if !errors.Is(err, stepErr) || !errors.Is(err, undoErr) {
		t.Fatalf("Apply error = %v, want both the step and the undo failure", err)
	}
	stale := fakeRoute(t, "fd20:0:99::/64", fakeIndex, routeProtocol, netA.Address.String())
	want := before
	want.Routes = slices.DeleteFunc(slices.Clone(want.Routes), func(s string) bool { return s == routeKey(stale) })
	if got := f.state(); !equalState(got, want) {
		t.Errorf("state after Apply\n%+v\nwant\n%+v", got, want)
	}
}

// TestApplyReplacesNetwork checks that a successful Apply removes the
// earlier network's address and the routes the new one lacks, and keeps
// configuration it does not own.
func TestApplyReplacesNetwork(t *testing.T) {
	f := applied(t)
	useFake(t, f)
	if err := ApplyWithPolicy("tun0", netB, rollbackPolicy); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	src := netB.Address.String()
	want := (&fakeKernel{
		mtu: netB.MTU,
		up:  true,
		addrs: []netlink.Addr{
			{IPNet: ipNetOf(t, src+"/128"), Flags: unix.IFA_F_NODAD},
			{IPNet: ipNetOf(t, "fe80::1234/64"), Flags: unix.IFA_F_NODAD, Scope: unix.RT_SCOPE_LINK},
		},
		routes: []netlink.Route{
			fakeRoute(t, "fd00:0:1::/48", fakeIndex, routeProtocol, src),
			fakeRoute(t, "fd20:0:42::/64", fakeIndex, routeProtocol, src),
			fakeRoute(t, "fd20:0:77::/64", fakeIndex, unix.RTPROT_STATIC, ""),
			fakeRoute(t, "2001:db8:5::/48", fakeIndex+1, unix.RTPROT_STATIC, ""),
		},
	}).state()
	if got := f.state(); !equalState(got, want) {
		t.Errorf("state after Apply\n%+v\nwant\n%+v", got, want)
	}
}

func equalState(a, b fakeState) bool {
	return a.MTU == b.MTU && a.Up == b.Up && a.IPv6Off == b.IPv6Off &&
		slices.Equal(a.Addrs, b.Addrs) && slices.Equal(a.Routes, b.Routes)
}
