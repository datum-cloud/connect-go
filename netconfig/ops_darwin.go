// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// netOps is the kernel interface Apply and Clear change the tunnel
// interface through. Tests replace it to make a chosen step fail.
type netOps interface {
	link(name string) (link, error)
	isUp(index int) (bool, error)
	routes() ([]routeEntry, error)
	addrs(index int) ([]netip.Prefix, error)

	setMTU(name string, mtu int) error
	setUp(name string, index int, up bool) error
	addAddr(name string, p netip.Prefix) error
	delAddr(name string, a netip.Addr) error
	addRoute(name string, index int, p netip.Prefix) error
	delRoute(name string, index int, p netip.Prefix) error
}

// ops is the netOps in use. Only tests change it.
var ops netOps = kernelOps{}

// kernelOps changes the running kernel. It reads the routing table and the
// interface flags through sysctl, changes routes through a routing socket,
// and changes addresses, the MTU and the flags with ioctls. It never runs
// ifconfig or route.
type kernelOps struct{}

func (kernelOps) link(name string) (link, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return link{}, err
	}
	for _, ifi := range ifs {
		if ifi.Name == name {
			return link{name: ifi.Name, index: ifi.Index, mtu: ifi.MTU, up: ifi.Flags&net.FlagUp != 0}, nil
		}
	}
	return link{}, errNoLink
}

func (kernelOps) isUp(index int) (bool, error) {
	flags, err := interfaceFlags(index)
	if err != nil {
		return false, err
	}
	return flags&unix.IFF_UP != 0, nil
}

func (kernelOps) routes() ([]routeEntry, error) {
	rib, err := route.FetchRIB(unix.AF_INET6, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	return parseRoutes(msgs), nil
}

func (kernelOps) addrs(index int) ([]netip.Prefix, error) {
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() != nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		ones, bits := n.Mask.Size()
		if !ok || bits != 128 {
			continue
		}
		out = append(out, netip.PrefixFrom(ip, ones))
	}
	return out, nil
}

func (kernelOps) setMTU(name string, mtu int) error {
	return withSocket(unix.AF_INET, func(fd int) error {
		ifr := unix.IfreqMTU{MTU: int32(mtu)}
		copy(ifr.Name[:], name)
		return unix.IoctlSetIfreqMTU(fd, &ifr)
	})
}

func (kernelOps) setUp(name string, index int, up bool) error {
	flags, err := interfaceFlags(index)
	if err != nil {
		return err
	}
	if up {
		flags |= unix.IFF_UP
	} else {
		flags &^= unix.IFF_UP
	}
	return withSocket(unix.AF_INET, func(fd int) error {
		return ioctlIn(fd, unix.SIOCSIFFLAGS, ifreqFlags(name, flags))
	})
}

func (kernelOps) addAddr(name string, p netip.Prefix) error {
	return withSocket(unix.AF_INET6, func(fd int) error {
		return ioctlIn(fd, siocAIFADDRIn6, in6Aliasreq(name, p))
	})
}

func (kernelOps) delAddr(name string, a netip.Addr) error {
	return withSocket(unix.AF_INET6, func(fd int) error {
		return ioctlIn(fd, siocDIFADDRIn6, in6Ifreq(name, a))
	})
}

func (kernelOps) addRoute(name string, index int, p netip.Prefix) error {
	return writeRouteMessage(unix.RTM_ADD, name, index, p)
}

func (kernelOps) delRoute(name string, index int, p netip.Prefix) error {
	return writeRouteMessage(unix.RTM_DELETE, name, index, p)
}

// withSocket runs fn with a datagram socket of the address family, the
// handle the interface ioctls take.
func withSocket(family int, fn func(fd int) error) error {
	fd, err := socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return fn(fd)
}

// socket opens a socket that a child process does not inherit. macOS
// has no SOCK_CLOEXEC, so the fork lock keeps a concurrent fork from
// copying it before it is marked.
func socket(family, typ, proto int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(family, typ, proto)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	return fd, nil
}

// ioctlIn runs an ioctl that only passes arg into the kernel, an _IOW
// request. IoctlSetString hands the kernel a pointer to a copy of its
// argument, which is all such a request needs; the copy is one NUL byte
// longer than arg, and the kernel reads only the request's own size.
func ioctlIn(fd int, req uint, arg []byte) error {
	if ioctlSize(req) != len(arg) {
		return fmt.Errorf("netconfig: ioctl %#x takes %d bytes, not %d", req, ioctlSize(req), len(arg))
	}
	return unix.IoctlSetString(fd, req, string(arg))
}

// interfaceFlags returns the kernel's flags word of an interface, as the
// interface list of the routing sysctl reports it.
func interfaceFlags(index int) (int, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeInterface, index)
	if err != nil {
		return 0, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeInterface, rib)
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		if im, ok := m.(*route.InterfaceMessage); ok && im.Index == index {
			return im.Flags, nil
		}
	}
	return 0, errNoLink
}

// routeSeq numbers the messages this process writes to routing sockets.
var routeSeq atomic.Uint32

// writeRouteMessage adds or deletes this package's route to p through
// the interface, with one message on a new routing socket. The kernel
// reports a failure as the write's error: EEXIST when an add meets a
// route that is there, ESRCH when a delete finds none.
func writeRouteMessage(typ int, name string, index int, p netip.Prefix) error {
	b, err := routeMessage(typ, int(routeSeq.Add(1)), name, index, p)
	if err != nil {
		return err
	}
	fd, err := socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// The kernel would echo the message back to this socket. Nothing reads
	// it, so ask for no copy.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_USELOOPBACK, 0); err != nil {
		return err
	}
	n, err := unix.Write(fd, b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return fmt.Errorf("netconfig: short write to the routing socket: %d of %d bytes", n, len(b))
	}
	return nil
}

// routeMessage encodes the RTM_ADD or RTM_DELETE message for this
// package's route to p: unscoped, out of the interface with no gateway,
// as "route add -inet6 P -interface NAME" would send, and marked with
// routeFlagOwned. A /128 is a host route and carries no netmask.
func routeMessage(typ, seq int, name string, index int, p netip.Prefix) ([]byte, error) {
	if !ipv6Prefix(p) {
		return nil, fmt.Errorf("netconfig: route %s is not IPv6", p)
	}
	p = p.Masked()
	flags := routeFlags
	addrs := []route.Addr{
		unix.RTAX_DST:     &route.Inet6Addr{IP: p.Addr().As16()},
		unix.RTAX_GATEWAY: &route.LinkAddr{Index: index, Name: name},
	}
	if p.Bits() == 128 {
		flags |= unix.RTF_HOST
	} else {
		addrs = append(addrs, &route.Inet6Addr{IP: mask6(p.Bits())})
	}
	m := route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    typ,
		Flags:   flags,
		Seq:     seq,
		Addrs:   addrs,
	}
	return m.Marshal()
}

// parseRoutes turns routing table entries into routeEntry values. It
// keeps the IPv6 routes whose destination and netmask it can read and
// skips the rest.
func parseRoutes(msgs []route.Message) []routeEntry {
	var out []routeEntry
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || len(m.Addrs) <= unix.RTAX_DST {
			continue
		}
		dst, ok := m.Addrs[unix.RTAX_DST].(*route.Inet6Addr)
		if !ok {
			continue
		}
		bits := 128
		if m.Flags&unix.RTF_HOST == 0 && len(m.Addrs) > unix.RTAX_NETMASK && m.Addrs[unix.RTAX_NETMASK] != nil {
			mask, ok := m.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
			if !ok {
				continue
			}
			if bits = maskBits(mask.IP); bits < 0 {
				continue
			}
		}
		r := routeEntry{
			prefix: netip.PrefixFrom(netip.AddrFrom16(dst.IP), bits).Masked(),
			index:  m.Index,
			flags:  m.Flags,
		}
		if len(m.Addrs) > unix.RTAX_GATEWAY {
			_, r.linkGateway = m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		}
		out = append(out, r)
	}
	return out
}

// mask6 returns the IPv6 netmask of a prefix length.
func mask6(bits int) [16]byte {
	var m [16]byte
	for i := range m {
		switch {
		case bits >= 8:
			m[i] = 0xff
			bits -= 8
		case bits > 0:
			m[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return m
}

// maskBits returns the prefix length of a contiguous netmask, or -1.
func maskBits(m [16]byte) int {
	bits := 0
	for i, b := range m {
		if b == 0xff {
			bits += 8
			continue
		}
		ones := 0
		for b&0x80 != 0 {
			ones++
			b <<= 1
		}
		if b != 0 {
			return -1
		}
		bits += ones
		for _, rest := range m[i+1:] {
			if rest != 0 {
				return -1
			}
		}
		return bits
	}
	return bits
}

// The interface ioctls take C structs from <net/if.h> and
// <netinet6/in6_var.h>. Their sizes are part of each request number, so
// encoding a struct to a different size makes the request fail rather
// than misread. Every field is in the host's byte order, except addresses.
const (
	sizeofIfreq         = 32         // struct ifreq
	sizeofIn6Ifreq      = 288        // struct in6_ifreq; its union holds the interface statistics
	sizeofIn6Aliasreq   = 128        // struct in6_aliasreq, with 64-bit time_t
	sizeofSockaddrIn6   = 28         // struct sockaddr_in6
	in6IffNodad         = 0x20       // IN6_IFF_NODAD
	nd6InfiniteLifetime = 0xffffffff // ND6_INFINITE_LIFETIME
)

// The IPv6 address requests, which golang.org/x/sys/unix does not define.
var (
	siocAIFADDRIn6 = iow('i', 26, sizeofIn6Aliasreq) // SIOCAIFADDR_IN6: add or change an address
	siocDIFADDRIn6 = iow('i', 25, sizeofIn6Ifreq)    // SIOCDIFADDR_IN6: delete an address
)

// iow is the _IOW macro of <sys/ioccom.h>: a request that copies size
// bytes into the kernel.
func iow(group byte, num uint, size int) uint {
	const iocIn = 0x80000000
	const iocParmMask = 0x1fff
	return iocIn | uint(size&iocParmMask)<<16 | uint(group)<<8 | num
}

// ioctlSize is the argument size a request number encodes.
func ioctlSize(req uint) int { return int(req>>16) & 0x1fff }

// ifreqFlags encodes a struct ifreq that sets an interface's flags.
func ifreqFlags(name string, flags int) []byte {
	b := make([]byte, sizeofIfreq)
	copy(b[:unix.IFNAMSIZ], name)
	binary.NativeEndian.PutUint16(b[unix.IFNAMSIZ:], uint16(flags))
	return b
}

// in6Ifreq encodes a struct in6_ifreq that names an address of an
// interface, as SIOCDIFADDR_IN6 takes.
func in6Ifreq(name string, a netip.Addr) []byte {
	b := make([]byte, sizeofIn6Ifreq)
	copy(b[:unix.IFNAMSIZ], name)
	putSockaddrIn6(b[unix.IFNAMSIZ:], a.As16())
	return b
}

// in6Aliasreq encodes a struct in6_aliasreq that adds p's address with
// p's prefix length to an interface, valid and preferred forever, and
// without duplicate address detection, which a dedicated tunnel has no
// use for.
func in6Aliasreq(name string, p netip.Prefix) []byte {
	b := make([]byte, sizeofIn6Aliasreq)
	copy(b[:unix.IFNAMSIZ], name)
	const (
		addrOff     = unix.IFNAMSIZ               // ifra_addr
		dstOff      = addrOff + sizeofSockaddrIn6 // ifra_dstaddr, left empty
		maskOff     = dstOff + sizeofSockaddrIn6  // ifra_prefixmask
		flagsOff    = maskOff + sizeofSockaddrIn6 // ifra_flags
		lifetimeOff = flagsOff + 4                // ifra_lifetime: two time_t, then vltime and pltime
	)
	putSockaddrIn6(b[addrOff:], p.Addr().As16())
	putSockaddrIn6(b[maskOff:], mask6(p.Bits()))
	binary.NativeEndian.PutUint32(b[flagsOff:], in6IffNodad)
	binary.NativeEndian.PutUint32(b[lifetimeOff+16:], nd6InfiniteLifetime)
	binary.NativeEndian.PutUint32(b[lifetimeOff+20:], nd6InfiniteLifetime)
	return b
}

// putSockaddrIn6 writes a struct sockaddr_in6 for ip to b.
func putSockaddrIn6(b []byte, ip [16]byte) {
	b[0] = sizeofSockaddrIn6
	b[1] = unix.AF_INET6
	copy(b[8:24], ip[:])
}
