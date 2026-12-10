// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
)

// fakeKernel is a kernel with interfaces and one routing table, which
// behaves as macOS does where Apply and Clear rely on it: an address keeps
// its prefix length and comes with a local route to itself out of lo0,
// adding a route that exists fails with EEXIST unless the kernel cloned
// it, and deleting what is not there fails with ESRCH or EADDRNOTAVAIL.
type fakeKernel struct {
	links map[string]*fakeLink
	table []routeEntry
	// failOn makes the call whose description it names fail.
	failOn string
	// calls are the changes made, in order.
	calls []string
}

type fakeLink struct {
	index int
	mtu   int
	up    bool
	addrs []netip.Prefix
}

var errInjected = errors.New("injected failure")

func newFakeKernel() *fakeKernel {
	return &fakeKernel{links: map[string]*fakeLink{
		"utun1000": {index: 20, mtu: 1280},
		"en0":      {index: 4, mtu: 1500, up: true, addrs: []netip.Prefix{netip.MustParsePrefix("2001:db8:9::5/64")}},
	}}
}

// state is a copy of everything the fake holds, for comparing.
type fakeState struct {
	links  map[string]fakeLink
	routes []routeEntry
}

func (k *fakeKernel) state() fakeState {
	s := fakeState{links: map[string]fakeLink{}}
	for name, l := range k.links {
		c := *l
		c.addrs = slices.Clone(l.addrs)
		slices.SortFunc(c.addrs, netip.Prefix.Compare)
		if len(c.addrs) == 0 {
			c.addrs = nil
		}
		s.links[name] = c
	}
	s.routes = slices.Clone(k.table)
	if len(s.routes) == 0 {
		s.routes = nil
	}
	slices.SortFunc(s.routes, func(a, b routeEntry) int { return a.prefix.Compare(b.prefix) })
	return s
}

func (k *fakeKernel) change(format string, args ...any) error {
	call := fmt.Sprintf(format, args...)
	if call == k.failOn {
		return errInjected
	}
	k.calls = append(k.calls, call)
	return nil
}

func (k *fakeKernel) byIndex(index int) *fakeLink {
	for _, l := range k.links {
		if l.index == index {
			return l
		}
	}
	return nil
}

func (k *fakeKernel) link(name string) (link, error) {
	l, ok := k.links[name]
	if !ok {
		return link{}, errNoLink
	}
	return link{name: name, index: l.index, mtu: l.mtu, up: l.up}, nil
}

func (k *fakeKernel) isUp(index int) (bool, error) {
	l := k.byIndex(index)
	if l == nil {
		return false, errNoLink
	}
	return l.up, nil
}

func (k *fakeKernel) routes() ([]routeEntry, error) { return slices.Clone(k.table), nil }

func (k *fakeKernel) addrs(index int) ([]netip.Prefix, error) {
	l := k.byIndex(index)
	if l == nil {
		return nil, errNoLink
	}
	return slices.Clone(l.addrs), nil
}

func (k *fakeKernel) setMTU(name string, mtu int) error {
	if err := k.change("mtu %s %d", name, mtu); err != nil {
		return err
	}
	k.links[name].mtu = mtu
	return nil
}

func (k *fakeKernel) setUp(name string, index int, up bool) error {
	if err := k.change("up %s %v", name, up); err != nil {
		return err
	}
	k.links[name].up = up
	return nil
}

func (k *fakeKernel) addAddr(name string, p netip.Prefix) error {
	if err := k.change("add address %s %s", name, p); err != nil {
		return err
	}
	l := k.links[name]
	if i := slices.IndexFunc(l.addrs, func(a netip.Prefix) bool { return a.Addr() == p.Addr() }); i >= 0 {
		if l.addrs[i].Bits() != p.Bits() {
			return unix.EINVAL
		}
		return nil
	}
	l.addrs = append(l.addrs, p)
	k.table = append(k.table, localRoute(p.Addr()))
	return nil
}

// localRoute is the route macOS adds to an address of an interface, which
// delivers the address's packets through lo0.
func localRoute(a netip.Addr) routeEntry {
	return routeEntry{
		prefix:      netip.PrefixFrom(a, 128),
		index:       1,
		flags:       unix.RTF_UP | unix.RTF_HOST | unix.RTF_LLINFO | unix.RTF_LOCAL,
		linkGateway: true,
	}
}

func (k *fakeKernel) delAddr(name string, a netip.Addr) error {
	if err := k.change("delete address %s %s", name, a); err != nil {
		return err
	}
	l := k.links[name]
	i := slices.IndexFunc(l.addrs, func(p netip.Prefix) bool { return p.Addr() == a })
	if i < 0 {
		return unix.EADDRNOTAVAIL
	}
	l.addrs = slices.Delete(l.addrs, i, i+1)
	k.table = slices.DeleteFunc(k.table, func(r routeEntry) bool { return r == localRoute(a) })
	return nil
}

func (k *fakeKernel) addRoute(name string, index int, p netip.Prefix) error {
	if err := k.change("add route %s %s", name, p); err != nil {
		return err
	}
	// The kernel replaces a route it cloned rather than refuse the add.
	k.table = slices.DeleteFunc(k.table, func(r routeEntry) bool {
		return r.prefix == p && !r.scoped() && r.flags&unix.RTF_WASCLONED != 0
	})
	if slices.ContainsFunc(k.table, func(r routeEntry) bool { return r.prefix == p && !r.scoped() }) {
		return unix.EEXIST
	}
	flags := routeFlags
	if p.Bits() == 128 {
		flags |= unix.RTF_HOST
	}
	k.table = append(k.table, routeEntry{prefix: p, index: index, flags: flags, linkGateway: true})
	return nil
}

func (k *fakeKernel) delRoute(name string, index int, p netip.Prefix) error {
	if err := k.change("delete route %s %s", name, p); err != nil {
		return err
	}
	i := slices.IndexFunc(k.table, func(r routeEntry) bool { return r.prefix == p && !r.scoped() })
	if i < 0 {
		return unix.ESRCH
	}
	k.table = slices.Delete(k.table, i, i+1)
	return nil
}

func useFake(t *testing.T, k *fakeKernel) {
	t.Helper()
	old := ops
	ops = k
	t.Cleanup(func() { ops = old })
}

var (
	testPolicy = RoutePolicy{
		AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48")},
		AllowedPrefixes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20::/32"),
			netip.MustParsePrefix("fd53::/16"),
		},
	}
	testFirst = connect.Network{
		Prefix:  netip.MustParsePrefix("fd00:0:1::1:0:0/96"),
		Address: netip.MustParseAddr("fd00:0:1::1:0:1"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20:0:99::/64"),
			netip.MustParsePrefix("fd53::53/128"),
		},
		MTU: 1280,
	}
	testSecond = connect.Network{
		Prefix:  netip.MustParsePrefix("fd00:0:1::2:0:0/96"),
		Address: netip.MustParseAddr("fd00:0:1::2:0:7"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20:0:42::/64"),
		},
		MTU: 1300,
	}
)

// checkFake checks that utun1000 holds exactly nw: its MTU, up, its
// address as the only global one, and an owned route for each of its
// routes and no other.
func checkFake(t *testing.T, k *fakeKernel, nw connect.Network) {
	t.Helper()
	l := k.links["utun1000"]
	if nw.MTU != 0 && l.mtu != nw.MTU {
		t.Errorf("MTU = %d, want %d", l.mtu, nw.MTU)
	}
	var global []netip.Prefix
	for _, a := range l.addrs {
		if a.Addr().IsGlobalUnicast() {
			global = append(global, a)
		}
	}
	var wantAddrs []netip.Prefix
	if nw.Address.IsValid() {
		wantAddrs = []netip.Prefix{netip.PrefixFrom(nw.Address, 128)}
	}
	if !slices.Equal(global, wantAddrs) {
		t.Errorf("addresses = %v, want %v", global, wantAddrs)
	}
	var got []netip.Prefix
	for _, r := range k.table {
		if ownedRoute(r, l.index) {
			got = append(got, r.prefix)
		}
	}
	want := slices.Clone(nw.Routes)
	slices.SortFunc(got, netip.Prefix.Compare)
	slices.SortFunc(want, netip.Prefix.Compare)
	if !slices.Equal(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
}

func TestApplyFake(t *testing.T) {
	k := newFakeKernel()
	// Config Apply must leave alone: a link-local address on the tunnel,
	// a route another manager owns on it, and a scoped route.
	k.links["utun1000"].addrs = []netip.Prefix{netip.MustParsePrefix("fe80::1/64")}
	foreign := routeEntry{prefix: netip.MustParsePrefix("fd20:0:77::/64"), index: 20, flags: unix.RTF_UP | unix.RTF_STATIC, linkGateway: true}
	scoped := routeEntry{prefix: netip.MustParsePrefix("fd20:0:42::/64"), index: 4, flags: unix.RTF_UP | unix.RTF_IFSCOPE | unix.RTF_GATEWAY}
	k.table = []routeEntry{foreign, scoped}
	useFake(t, k)

	if err := ApplyWithPolicy("utun1000", testFirst, testPolicy); err != nil {
		t.Fatalf("Apply first: %v", err)
	}
	checkFake(t, k, testFirst)
	if !k.links["utun1000"].up {
		t.Error("utun1000 is down after Apply")
	}

	// Applying the same network again changes nothing.
	k.calls = nil
	if err := ApplyWithPolicy("utun1000", testFirst, testPolicy); err != nil {
		t.Fatalf("Apply first again: %v", err)
	}
	if len(k.calls) != 0 {
		t.Errorf("Apply of the applied network made changes: %v", k.calls)
	}

	// An unscoped route of another owner is never replaced, and the
	// refusal changes nothing.
	conflict := testSecond
	conflict.Routes = append(slices.Clone(testSecond.Routes), foreign.prefix)
	before := k.state()
	k.calls = nil
	if err := ApplyWithPolicy("utun1000", conflict, testPolicy); err == nil {
		t.Fatal("Apply succeeded with another manager's route to a wanted prefix")
	}
	if len(k.calls) != 0 || !reflect.DeepEqual(k.state(), before) {
		t.Errorf("refused Apply made changes: %v", k.calls)
	}

	// Twice, as Apply must be idempotent.
	for i := range 2 {
		if err := ApplyWithPolicy("utun1000", testSecond, testPolicy); err != nil {
			t.Fatalf("Apply second (%d): %v", i+1, err)
		}
		checkFake(t, k, testSecond)
	}
	if !slices.Contains(k.links["utun1000"].addrs, netip.MustParsePrefix("fe80::1/64")) {
		t.Error("Apply removed the link-local address")
	}
	if !slices.Contains(k.table, foreign) || !slices.Contains(k.table, scoped) {
		t.Errorf("Apply removed a route it does not own: %v", k.table)
	}

	for range 2 {
		if err := Clear("utun1000", testSecond); err != nil {
			t.Fatalf("Clear: %v", err)
		}
	}
	checkFake(t, k, connect.Network{})
	if !slices.Contains(k.table, foreign) || !slices.Contains(k.table, scoped) {
		t.Errorf("Clear removed a route it does not own: %v", k.table)
	}
	if err := Clear("utun1001", testSecond); err != nil {
		t.Errorf("Clear of a missing interface: %v", err)
	}
}

func TestApplyFakeRefuses(t *testing.T) {
	k := newFakeKernel()
	useFake(t, k)
	for name, nw := range map[string]connect.Network{
		"no address":         {Routes: testFirst.Routes},
		"address outside":    {Address: netip.MustParseAddr("fd99::1")},
		"route outside":      {Address: testFirst.Address, Routes: []netip.Prefix{netip.MustParsePrefix("fd99::/64")}},
		"default route":      {Address: testFirst.Address, Routes: []netip.Prefix{netip.MustParsePrefix("::/0")}},
		"IPv4 route":         {Address: testFirst.Address, Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		"link-local address": {Address: netip.MustParseAddr("fe80::1")},
	} {
		if err := ApplyWithPolicy("utun1000", nw, testPolicy); err == nil {
			t.Errorf("%s: Apply succeeded", name)
		}
	}
	if err := Apply("utun1000", testFirst); err == nil {
		t.Error("Apply succeeded with routes and no route policy")
	}
	// en0 exists, but is not a utun interface.
	for _, name := range []string{"utun1001", "../utun1", "utun", "UTUN1", "utun1000000000000", "en0"} {
		if err := ApplyWithPolicy(name, testFirst, testPolicy); err == nil {
			t.Errorf("Apply to %q succeeded", name)
		}
	}
	for name, mtu := range map[string]int{"MTU below 1280": 1279, "MTU above 65535": 65536, "negative MTU": -1} {
		nw := testFirst
		nw.MTU = mtu
		if err := ApplyWithPolicy("utun1000", nw, testPolicy); err == nil {
			t.Errorf("%s: Apply succeeded", name)
		}
	}
	if len(k.calls) != 0 {
		t.Errorf("refused Applies made changes: %v", k.calls)
	}
}

// TestApplyFakeRollsBack fails each change of an Apply in turn and checks
// that the interface keeps the configuration it had.
func TestApplyFakeRollsBack(t *testing.T) {
	for _, from := range []struct {
		name string
		nw   *connect.Network
	}{{"new interface", nil}, {"applied interface", &testFirst}} {
		// Find the changes Apply makes from this starting point.
		start := func() *fakeKernel {
			k := newFakeKernel()
			useFake(t, k)
			if from.nw != nil {
				if err := ApplyWithPolicy("utun1000", *from.nw, testPolicy); err != nil {
					t.Fatal(err)
				}
			}
			k.calls = nil
			return k
		}
		k := start()
		if err := ApplyWithPolicy("utun1000", testSecond, testPolicy); err != nil {
			t.Fatal(err)
		}
		steps := k.calls
		if len(steps) < 3 {
			t.Fatalf("%s: Apply made only %v", from.name, steps)
		}
		for _, step := range steps {
			t.Run(from.name+"/"+step, func(t *testing.T) {
				k := start()
				before := k.state()
				k.failOn = step
				err := ApplyWithPolicy("utun1000", testSecond, testPolicy)
				if !errors.Is(err, errInjected) {
					t.Fatalf("Apply error = %v, want the injected failure", err)
				}
				if after := k.state(); !reflect.DeepEqual(after, before) {
					t.Errorf("after the failure the kernel holds\n%+v\nwant\n%+v\n(changes: %v)", after, before, k.calls)
				}
			})
		}
	}
}

// TestApplyFakeOwnAddressRoute applies a network whose routes include its
// own address and a cloned route's destination, twice. The kernel's route
// to the address and the clone are neither conflicts nor routes to add. A
// wider route written with the address, a /127 here, is still added.
func TestApplyFakeOwnAddressRoute(t *testing.T) {
	k := newFakeKernel()
	peer := netip.MustParsePrefix("fd20:0:99::5/128")
	k.table = []routeEntry{{prefix: peer, index: 20, flags: routeFlags | unix.RTF_HOST | unix.RTF_WASCLONED, linkGateway: true}}
	useFake(t, k)
	nw := testFirst
	wider := netip.PrefixFrom(nw.Address, 127)
	nw.Routes = append(slices.Clone(testFirst.Routes), netip.PrefixFrom(nw.Address, 128), peer, wider)
	for i := range 2 {
		if err := ApplyWithPolicy("utun1000", nw, testPolicy); err != nil {
			t.Fatalf("Apply (%d): %v", i+1, err)
		}
	}
	applied := nw
	applied.Routes = append(slices.Clone(testFirst.Routes), peer, wider.Masked())
	checkFake(t, k, applied)
	if !slices.Contains(k.table, localRoute(nw.Address)) {
		t.Errorf("Apply removed the kernel's route to the address: %v", k.table)
	}
}

func TestApplyFakeReplacesPrefixLength(t *testing.T) {
	k := newFakeKernel()
	// An earlier configuration left the address with a /64.
	k.links["utun1000"].addrs = []netip.Prefix{netip.PrefixFrom(testFirst.Address, 64)}
	useFake(t, k)
	if err := ApplyWithPolicy("utun1000", testFirst, testPolicy); err != nil {
		t.Fatal(err)
	}
	checkFake(t, k, testFirst)
}

func TestApplyFakeBringsUp(t *testing.T) {
	k := newFakeKernel()
	useFake(t, k)
	if err := ApplyWithPolicy("utun1000", testFirst, testPolicy); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.calls, "up utun1000 true") {
		t.Errorf("Apply did not bring the interface up: %v", k.calls)
	}
	// Routes go in only once the interface is up.
	up := slices.Index(k.calls, "up utun1000 true")
	for i, c := range k.calls {
		if strings.HasPrefix(c, "add route") && i < up {
			t.Errorf("%s came before the interface was up", c)
		}
	}
}

func TestPlanRoutes(t *testing.T) {
	const index = 20
	owned := func(p string) routeEntry {
		return routeEntry{prefix: netip.MustParsePrefix(p), index: index, flags: routeFlags, linkGateway: true}
	}
	routes := []routeEntry{
		owned("fd00:0:1::/48"),
		owned("fd20:0:99::/64"),
		// Not this package's: another interface, no owner flag, a
		// gateway, a clone, and a scoped route to a wanted prefix.
		{prefix: netip.MustParsePrefix("fd20:0:1::/64"), index: index + 1, flags: routeFlags, linkGateway: true},
		{prefix: netip.MustParsePrefix("fd20:0:2::/64"), index: index, flags: unix.RTF_UP | unix.RTF_STATIC, linkGateway: true},
		{prefix: netip.MustParsePrefix("fd20:0:3::/64"), index: index, flags: routeFlags | unix.RTF_GATEWAY},
		{prefix: netip.MustParsePrefix("fd20:0:4::1/128"), index: index, flags: routeFlags | unix.RTF_WASCLONED, linkGateway: true},
		{prefix: netip.MustParsePrefix("fd20:0:42::/64"), index: 4, flags: unix.RTF_UP | unix.RTF_IFSCOPE},
		// The kernel's route to another interface's address.
		localRoute(netip.MustParseAddr("fd20:0:5::1")),
	}
	want := []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48"), netip.MustParsePrefix("fd20:0:42::/64")}
	present, stale, err := planRoutes(routes, index, want)
	if err != nil {
		t.Fatal(err)
	}
	if wantPresent := map[netip.Prefix]bool{want[0]: true, want[1]: false}; !maps.Equal(present, wantPresent) {
		t.Errorf("present = %v, want %v", present, wantPresent)
	}
	if !slices.Equal(stale, []routeEntry{owned("fd20:0:99::/64")}) {
		t.Errorf("stale = %v", stale)
	}
	for _, r := range append(slices.Clone(routes[2:5]), routes[7]) {
		if _, _, err := planRoutes(routes, index, []netip.Prefix{r.prefix}); err == nil {
			t.Errorf("planRoutes allowed replacing %+v", r)
		}
	}
	// The kernel replaces a route it cloned, so a clone is no conflict.
	clone := routes[5].prefix
	if present, _, err := planRoutes(routes, index, []netip.Prefix{clone}); err != nil || !maps.Equal(present, map[netip.Prefix]bool{clone: false}) {
		t.Errorf("planRoutes to a cloned route's destination = %v, %v; want it to add the route", present, err)
	}
	dup := append(slices.Clone(routes), owned("fd00:0:1::/48"))
	if _, _, err := planRoutes(dup, index, want); err == nil {
		t.Error("planRoutes accepted two routes to one wanted prefix")
	}
}

func TestStaleAddrs(t *testing.T) {
	want := netip.MustParseAddr("fd00:0:1::1:0:1")
	addrs := []netip.Prefix{
		netip.MustParsePrefix("fd00:0:1::1:0:1/128"),
		netip.MustParsePrefix("fd00:0:1::2:0:1/128"),
		netip.MustParsePrefix("fe80::1/64"),
		netip.MustParsePrefix("2001:db8::1/64"),
	}
	got := staleAddrs(addrs, want)
	if !slices.Equal(got, []netip.Prefix{addrs[1], addrs[3]}) {
		t.Errorf("staleAddrs = %v, want %v and %v", got, addrs[1], addrs[3])
	}
}

func TestValidInterfaceName(t *testing.T) {
	for _, name := range []string{"utun0", "utun4", "utun1000", "utun12345678901"} {
		if !validInterfaceName(name) {
			t.Errorf("validInterfaceName rejected %q", name)
		}
	}
	// Only utun interfaces: Apply would set the MTU of any other interface
	// and remove its global addresses.
	for _, name := range []string{
		"", "utun", "0", "en0", "bridge100", "lo0", "utun01x", "utun-1", "utun1a", "UTUN1",
		"utun/1", "utun 1", "utun123456789012", "utun10000000000000", "utun1\x00", "xutun1",
	} {
		if validInterfaceName(name) {
			t.Errorf("validInterfaceName accepted %q", name)
		}
	}
}
