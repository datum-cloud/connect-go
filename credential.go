// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import "go.datum.net/connect-go/internal/core"

// Credential is what the client authenticates with: a [BearerToken]. Two
// credentials are the same when their tokens are equal, which is how the
// Client tells a rotated credential from the one that was just refused.
type Credential = core.Credential

// CredentialSource supplies the credential for each connection attempt.
// The Client asks again after a credential is refused, so a source that
// rereads a file or a keychain picks up a rotated credential.
type CredentialSource = core.CredentialSource

// BearerToken is a credential sent as an HTTP bearer token.
type BearerToken = core.BearerToken

// AudienceSource is implemented by a CredentialSource whose credentials
// name the gateway they are meant for. The Client calls CredentialFor in
// place of Credential, for every attempt, every refetch and every move back
// to HTTP/3, with the host of masque.Config.Authority in lowercase and
// without a port. CredentialSource implementations that don't need it are
// unaffected.
type AudienceSource = core.AudienceSource

// KeySource is implemented by an AudienceSource that signs a new credential
// with a key for every attempt, such as [credential.ConnectorKey]. The
// Client follows the SDK contract's rules for a Connector key's refusals,
// instead of refetching once:
//
//   - a 401 before the tunnel came up reports [StateDown] with
//     [ErrCredentialRefused] and is retried with a new credential after
//     waits of 1, 2, 4 and then 8 seconds, until Propagation after the
//     first 401 since Run started or a tunnel last came up. A 401 at or
//     after that deadline ends Run with [ErrRevoked];
//   - a 403 ends Run with ErrRevoked at once, whether it refused the
//     attempt's session or a move's new session.
//
// [New] fails with [ErrInvalidConfig] when the host of
// masque.Config.Authority is an IP address, when masque.Config.VPC isn't the
// source's VPC, or when Propagation isn't positive.
//
// [credential.ConnectorKey]: https://pkg.go.dev/go.datum.net/connect-go/credential#ConnectorKey
type KeySource = core.KeySource
