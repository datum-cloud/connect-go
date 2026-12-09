// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// The struct offsets and request numbers below are the ones the macOS SDK
// headers give, so a mistake in the encoders shows here rather than as a
// refused or misread ioctl on a real machine.

func TestIoctlRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  uint
		want uint
	}{
		// iow must reproduce the request numbers x/sys/unix takes from
		// the SDK headers.
		{"SIOCSIFFLAGS", iow('i', 16, sizeofIfreq), unix.SIOCSIFFLAGS},
		{"SIOCSIFMTU", iow('i', 52, sizeofIfreq), unix.SIOCSIFMTU},
		{"SIOCAIFADDR", iow('i', 26, 64), unix.SIOCAIFADDR},
		// <netinet6/in6_var.h> on a 64-bit Mac.
		{"SIOCAIFADDR_IN6", siocAIFADDRIn6, 0x8080691a},
		{"SIOCDIFADDR_IN6", siocDIFADDRIn6, 0x81206919},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, tc.got, tc.want)
		}
	}
	if got := ioctlSize(siocDIFADDRIn6); got != sizeofIn6Ifreq {
		t.Errorf("ioctlSize(SIOCDIFADDR_IN6) = %d, want %d", got, sizeofIn6Ifreq)
	}
}

func TestIoctlInChecksSize(t *testing.T) {
	// The size check comes before the ioctl, so no descriptor is needed.
	if err := ioctlIn(-1, siocAIFADDRIn6, make([]byte, sizeofIn6Aliasreq-1)); err == nil {
		t.Fatal("ioctlIn accepted an argument of the wrong size")
	}
}

func sockaddrIn6(ip string) []byte {
	b := make([]byte, sizeofSockaddrIn6)
	b[0], b[1] = 28, unix.AF_INET6
	a := netip.MustParseAddr(ip).As16()
	copy(b[8:], a[:])
	return b
}

func TestIn6Aliasreq(t *testing.T) {
	b := in6Aliasreq("utun42", netip.MustParsePrefix("fd00:0:1::1:0:1/128"))
	if len(b) != 128 {
		t.Fatalf("len = %d, want 128", len(b))
	}
	want := make([]byte, 128)
	copy(want, "utun42")
	copy(want[16:], sockaddrIn6("fd00:0:1::1:0:1"))                         // ifra_addr
	copy(want[72:], sockaddrIn6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")) // ifra_prefixmask
	binary.NativeEndian.PutUint32(want[100:], 0x20)                         // ifra_flags: IN6_IFF_NODAD
	binary.NativeEndian.PutUint32(want[120:], 0xffffffff)                   // ia6t_vltime
	binary.NativeEndian.PutUint32(want[124:], 0xffffffff)                   // ia6t_pltime
	if !bytes.Equal(b, want) {
		t.Fatalf("in6_aliasreq =\n%x\nwant\n%x", b, want)
	}
	// ifra_dstaddr stays empty: a family of zero tells the kernel there is
	// no peer address.
	if !bytes.Equal(b[44:72], make([]byte, 28)) {
		t.Errorf("ifra_dstaddr = %x, want zeros", b[44:72])
	}

	b = in6Aliasreq("utun42", netip.MustParsePrefix("fd00:0:1::/52"))
	if got := b[72+8 : 72+24]; !bytes.Equal(got, netip.MustParseAddr("ffff:ffff:ffff:f000::").AsSlice()) {
		t.Errorf("prefix mask of /52 = %x", got)
	}
}

func TestIn6Ifreq(t *testing.T) {
	b := in6Ifreq("utun7", netip.MustParseAddr("fd20::5"))
	if len(b) != 288 {
		t.Fatalf("len = %d, want 288", len(b))
	}
	want := make([]byte, 288)
	copy(want, "utun7")
	copy(want[16:], sockaddrIn6("fd20::5"))
	if !bytes.Equal(b, want) {
		t.Fatalf("in6_ifreq =\n%x\nwant\n%x", b, want)
	}
}

func TestIfreqFlags(t *testing.T) {
	b := ifreqFlags("utun7", unix.IFF_UP|unix.IFF_POINTOPOINT|unix.IFF_MULTICAST)
	want := make([]byte, 32)
	copy(want, "utun7")
	binary.NativeEndian.PutUint16(want[16:], 0x8011)
	if !bytes.Equal(b, want) {
		t.Fatalf("ifreq = %x, want %x", b, want)
	}
}

func TestMask(t *testing.T) {
	for bits := 0; bits <= 128; bits++ {
		m := mask6(bits)
		if got := maskBits(m); got != bits {
			t.Errorf("maskBits(mask6(%d)) = %d", bits, got)
		}
		if p := netip.PrefixFrom(netip.AddrFrom16(m), bits); p.Masked().Addr() != p.Addr() {
			t.Errorf("mask6(%d) = %s has bits past the prefix", bits, p.Addr())
		}
	}
	for _, s := range []string{"ffff:0:ffff::", "::1", "fffe:ffff::"} {
		if got := maskBits(netip.MustParseAddr(s).As16()); got != -1 {
			t.Errorf("maskBits(%s) = %d, want -1", s, got)
		}
	}
}

// rtMsghdr is the size of struct rt_msghdr on macOS, where a route
// message's addresses start.
const rtMsghdr = 92

func TestRouteMessage(t *testing.T) {
	const index = 23
	b, err := routeMessage(unix.RTM_ADD, 7, "utun1000", index, netip.MustParsePrefix("fd20:0:4c::/48"))
	if err != nil {
		t.Fatal(err)
	}
	ne := binary.NativeEndian
	if got := int(ne.Uint16(b[0:])); got != len(b) {
		t.Errorf("rtm_msglen = %d, want the message length %d", got, len(b))
	}
	if b[2] != unix.RTM_VERSION || b[3] != unix.RTM_ADD {
		t.Errorf("rtm_version, rtm_type = %d, %d; want %d, %d", b[2], b[3], unix.RTM_VERSION, unix.RTM_ADD)
	}
	if got := ne.Uint16(b[4:]); got != 0 {
		t.Errorf("rtm_index = %d, want 0: the route is unscoped", got)
	}
	flags := int(ne.Uint32(b[8:]))
	if want := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO1; flags != want {
		t.Errorf("rtm_flags = %#x, want %#x", flags, want)
	}
	if got := ne.Uint32(b[12:]); got != unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_NETMASK {
		t.Errorf("rtm_addrs = %#x, want DST, GATEWAY and NETMASK", got)
	}
	if got := ne.Uint32(b[20:]); got != 7 {
		t.Errorf("rtm_seq = %d, want 7", got)
	}

	body := b[rtMsghdr:]
	if !bytes.Equal(body[:28], sockaddrIn6("fd20:0:4c::")) {
		t.Errorf("destination = %x", body[:28])
	}
	gw := body[28:]
	// struct sockaddr_dl: len, family, index, type, nlen, alen, slen, data.
	wantGW := []byte{16, unix.AF_LINK, index, 0, 0, 8, 0, 0}
	wantGW = append(wantGW, "utun1000"...)
	if !bytes.Equal(gw[:16], wantGW) {
		t.Errorf("gateway = %x, want %x", gw[:16], wantGW)
	}
	if !bytes.Equal(gw[16:44], sockaddrIn6("ffff:ffff:ffff::")) {
		t.Errorf("netmask = %x", gw[16:44])
	}

	// The message reads back as the route it describes.
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		t.Fatal(err)
	}
	got := parseRoutes(msgs)
	want := []routeEntry{{prefix: netip.MustParsePrefix("fd20:0:4c::/48"), flags: flags, linkGateway: true}}
	if !slices.Equal(got, want) {
		t.Errorf("parsed = %+v, want %+v", got, want)
	}
}

func TestRouteMessageHost(t *testing.T) {
	b, err := routeMessage(unix.RTM_DELETE, 1, "utun1000", 23, netip.MustParsePrefix("fd53::53/128"))
	if err != nil {
		t.Fatal(err)
	}
	if b[3] != unix.RTM_DELETE {
		t.Errorf("rtm_type = %d, want RTM_DELETE", b[3])
	}
	if flags := binary.NativeEndian.Uint32(b[8:]); flags&unix.RTF_HOST == 0 {
		t.Errorf("rtm_flags = %#x, want RTF_HOST for a /128", flags)
	}
	if got := binary.NativeEndian.Uint32(b[12:]); got != unix.RTA_DST|unix.RTA_GATEWAY {
		t.Errorf("rtm_addrs = %#x, want DST and GATEWAY only", got)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseRoutes(msgs); len(got) != 1 || got[0].prefix != netip.MustParsePrefix("fd53::53/128") {
		t.Errorf("parsed = %+v", got)
	}
	if _, err := routeMessage(unix.RTM_ADD, 1, "utun1000", 23, netip.MustParsePrefix("10.0.0.0/8")); err == nil {
		t.Error("routeMessage accepted an IPv4 prefix")
	}
}

// kernelRoute encodes a routing table entry as the kernel dumps it, with
// the netmask in the kernel's short form: only the bytes up to its last
// nonzero one, and no family.
func kernelRoute(dst string, bits, index, flags int) []byte {
	var body []byte
	body = append(body, sockaddrIn6(dst)...)
	gw := make([]byte, 20) // struct sockaddr_dl
	gw[0], gw[1] = 20, unix.AF_LINK
	binary.NativeEndian.PutUint16(gw[2:], uint16(index))
	body = append(body, gw...)
	addrs := unix.RTA_DST | unix.RTA_GATEWAY
	if flags&unix.RTF_HOST == 0 {
		m := mask6(bits)
		n := 8
		for i, c := range m {
			if c != 0 {
				n = 8 + i + 1
			}
		}
		mask := make([]byte, (n+3)&^3)
		mask[0] = byte(n)
		copy(mask[8:], m[:n-8])
		if bits == 0 {
			mask = make([]byte, 4)
		}
		body = append(body, mask...)
		addrs |= unix.RTA_NETMASK
	}
	b := make([]byte, rtMsghdr, rtMsghdr+len(body))
	b = append(b, body...)
	ne := binary.NativeEndian
	ne.PutUint16(b[0:], uint16(len(b)))
	b[2], b[3] = unix.RTM_VERSION, unix.RTM_GET
	ne.PutUint16(b[4:], uint16(index))
	ne.PutUint32(b[8:], uint32(flags))
	ne.PutUint32(b[12:], uint32(addrs))
	return b
}

func TestParseRoutesKernelForm(t *testing.T) {
	owned := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO1
	var rib []byte
	rib = append(rib, kernelRoute("fd20:0:4c::", 48, 9, owned)...)
	rib = append(rib, kernelRoute("fd00:0:1::", 52, 9, owned)...)
	rib = append(rib, kernelRoute("fd53::53", 128, 9, owned|unix.RTF_HOST)...)
	rib = append(rib, kernelRoute("::", 0, 4, unix.RTF_UP|unix.RTF_GATEWAY)...)
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range parseRoutes(msgs) {
		got = append(got, r.prefix.String())
		if r.prefix.Bits() != 0 && (r.index != 9 || !ownedRoute(r, 9)) {
			t.Errorf("route %s: index %d, owned %v; want 9 and owned", r.prefix, r.index, ownedRoute(r, 9))
		}
	}
	want := []string{"fd20:0:4c::/48", "fd00:0:1::/52", "fd53::53/128", "::/0"}
	if !slices.Equal(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
}

// TestKernelReads reads the routing table and the loopback interface of
// the machine running the test. Reading needs no privileges.
func TestKernelReads(t *testing.T) {
	k := kernelOps{}
	lo, err := k.link("lo0")
	if err != nil {
		t.Fatal(err)
	}
	if lo.index <= 0 || !lo.up {
		t.Errorf("lo0 = %+v, want an index and up", lo)
	}
	if up, err := k.isUp(lo.index); err != nil || !up {
		t.Errorf("isUp(lo0) = %v, %v; want true", up, err)
	}
	addrs, err := k.addrs(lo.index)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(addrs, netip.MustParsePrefix("::1/128")) {
		t.Errorf("lo0 addresses = %v, want ::1/128", addrs)
	}
	routes, err := k.routes()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(routes, func(r routeEntry) bool {
		return r.prefix == netip.MustParsePrefix("::1/128") && r.index == lo.index
	}) {
		t.Errorf("no route to ::1 through lo0 among %d routes", len(routes))
	}
	if _, err := k.link("nosuch0"); err != errNoLink {
		t.Errorf("link(nosuch0) error = %v, want errNoLink", err)
	}
}
