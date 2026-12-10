// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package netconfig applies a connect.Network to a network interface: MTU,
// address and routes. It is the only package in this module that changes
// OS state, and it is optional; an app can apply the network itself, or
// hand it to an OS VPN framework such as macOS NetworkExtension.
//
// Apply, ApplyWithPolicy, and Clear are implemented on Linux and macOS. On
// every other platform they return an error wrapping errors.ErrUnsupported.
// Both need root, or CAP_NET_ADMIN on Linux.
//
// On Linux they talk to the kernel over netlink, and mark their routes with
// their own route protocol number. On macOS they change the address, the
// MTU and the interface flags with ioctls and the routes through a routing
// socket, and run no ifconfig or route command. The interface is a utun
// interface, such as the one tun.Create("utun", mtu) makes; they refuse
// any interface name other than utun and a unit number. Each route goes
// out of the interface with no gateway and is unscoped, as "route add
// -inet6 PREFIX -interface utunN" would make it, and carries the
// RTF_PROTO1 flag, which marks it as this package's: Clear and a later
// Apply remove only routes on the interface with that flag. A /128 route
// is a host route. A route to the assigned address alone is left to the
// kernel's own route to that address. The address has prefix length 128
// and no duplicate address detection. The kernel removes the interface's
// routes and addresses itself when the utun interface is closed.
//
// A route delete on macOS matches only the destination and the mask, not
// the interface or the flags. If this package's route is already gone, a
// delete can remove another route to the same destination, so the
// interface and the destinations it routes must be dedicated to this
// package.
package netconfig
