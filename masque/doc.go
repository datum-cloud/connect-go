// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package masque configures the MASQUE CONNECT-IP tunnel (RFC 9484) that a
// connect.Client keeps up. Pass a [Config] to connect.New. The client
// opens the tunnel to Datum's MASQUE provider over HTTP/3 with HTTP
// Datagrams (RFC 9297), falls back to HTTP/2 Extended CONNECT (RFC 8441)
// with DATAGRAM capsules when HTTP/3 is unavailable, and moves IPv6 packets
// between the tunnel and a connect.Device.
//
// The provider assigns the network in the tunnel: the connector's /96
// (ADDRESS_ASSIGN) and the destinations it may reach (ROUTE_ADVERTISEMENT).
// The client reports them as a connect.Network and never changes OS state.
//
// [Dial] opens a single session without the Client, as the probe example
// in examples/probe does. [GrantFile] and [GrantEnv] read the JSON that the
// grant authority's `grant create` prints.
//
// This package is written from the protocol specifications. It shares only
// the wire protocol with the provider, never its code.
//
// Inside this package, the identifier connect refers to the internal core
// package, whose types the connect package re-exports under the same
// names: connect.Network here is connect.Network to a caller.
package masque
