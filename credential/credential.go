// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package credential provides connect.CredentialSource implementations
// that supply a bearer token: Static, File, Env and Func return one that
// someone else issued, and ConnectorKey signs a new one with an Ed25519 key
// for every attempt. The MASQUE grant JSON sources, GrantFile and GrantEnv,
// live in the masque package.
package credential

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.datum.net/connect-go"
)

// Static always returns the same bearer token.
type Static string

// Credential implements connect.CredentialSource.
func (s Static) Credential(context.Context) (connect.Credential, error) {
	return bearer(string(s))
}

// File reads a bearer token from a file on every call, so a rotated token is
// picked up on the next attempt. Surrounding whitespace is dropped.
type File string

// Credential implements connect.CredentialSource.
func (f File) Credential(context.Context) (connect.Credential, error) {
	b, err := os.ReadFile(string(f))
	if err != nil {
		return nil, fmt.Errorf("credential: %w", err)
	}
	return bearer(string(b))
}

// Env reads a bearer token from an environment variable on every call.
type Env string

// Credential implements connect.CredentialSource.
func (e Env) Credential(context.Context) (connect.Credential, error) {
	v, ok := os.LookupEnv(string(e))
	if !ok {
		return nil, fmt.Errorf("credential: $%s is not set", string(e))
	}
	return bearer(v)
}

// Func adapts a function to a connect.CredentialSource, for a bearer token
// that application code supplies, such as one from the OS keychain. An
// empty or blank bearer token is an error, as from every other source.
type Func func(ctx context.Context) (connect.Credential, error)

// Credential implements connect.CredentialSource.
func (f Func) Credential(ctx context.Context) (connect.Credential, error) {
	cred, err := f(ctx)
	if err != nil {
		return nil, err
	}
	if tok, ok := cred.(connect.BearerToken); ok && strings.TrimSpace(string(tok)) == "" {
		return nil, errors.New("credential: empty bearer token")
	}
	return cred, nil
}

func bearer(s string) (connect.Credential, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("credential: empty bearer token")
	}
	return connect.BearerToken(s), nil
}
