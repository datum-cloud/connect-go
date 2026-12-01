// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package connect is the protocol-neutral core of Datum's client SDK,
// imported as go.datum.net/connect-go. A [Client] keeps one tunnel into a Datum gVPC up through a protocol
// [Driver]: it reconnects with backoff, refetches a refused credential once,
// and reports state changes, the assigned network and forwarding counters.
//
// The driver owns the tunnel and its packet loop, moving packets between
// the tunnel and a [Device] on the host side. The masque package is the
// first driver; WireGuard and IPsec drivers come later. A driver that hands
// the tunnel to the OS, as an IPsec driver may, uses no Device at all.
//
// The core never changes OS state. It reports the network a driver was
// assigned as a [Network] value, and the caller applies it, itself or with
// the optional netconfig package. That keeps the same code usable in a
// Linux daemon, a macOS system extension and, later, an embedded app.
//
// [Device] is an alias for wireguard-go's tun.Device, so importing this
// package also compiles wireguard-go's TUN support. That is deliberate:
// every driver, and wireguard-go itself, shares one device type.
package connect
