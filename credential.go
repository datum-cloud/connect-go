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
