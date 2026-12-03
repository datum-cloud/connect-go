// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package connect is Datum's client SDK, imported as
// go.datum.net/connect-go. A [Client] keeps one MASQUE CONNECT-IP tunnel
// into a Datum gVPC up: it reconnects with backoff, refetches a refused
// credential once, and reports state changes, the assigned network and
// forwarding counters.
//
// [New] creates a Client from a [Config]: the tunnel's masque.Config, a
// [CredentialSource] that supplies a [BearerToken] for every attempt, and
// optionally a [Backoff] and a logger. New checks the whole configuration
// and fails with an error wrapping [ErrInvalidConfig] when a required part
// is missing or malformed.
//
// [Client.Run] moves packets between the tunnel and a [Device] on the host
// side, such as a TUN interface from the tun package. It never closes the
// device.
//
// The client never changes OS state. It reports the network the provider
// assigned as a [Network] value, and the caller applies it, itself or with
// the optional netconfig package. That keeps the same code usable in a
// Linux daemon, a macOS system extension and, later, an embedded app.
//
// [Device] is an alias for the wireguard-go library's tun.Device, so
// importing this package also compiles that library's TUN support.
//
// # Contract version
//
// This package targets the Datum Connect SDK contract 0.1, the version
// [ContractVersion] reports at run time. The contract defines the client's
// states, credentials and MASQUE wire behavior; see [the pinned contract].
//
// [the pinned contract]: https://github.com/datum-cloud/enhancements/blob/1f635f65b2e8aaac49bb3c187aec39b94cd3163f/enhancements/networking/connectors/sdks/contract.md
package connect
