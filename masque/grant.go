// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	connect "go.datum.net/connect-go/internal/core"
)

// Grant is the part of the JSON that the grant authority's `grant create`
// prints that a client uses. A bare credential parses as a Grant with only
// Credential set.
type Grant struct {
	Credential string `json:"credential"`
	// VPC is the Galactic-VPC selector, namespace/name.
	VPC string `json:"vpc"`
}

// errEmptyCredential reports a credential source that holds no credential.
var errEmptyCredential = errors.New("masque: empty credential")

// ParseGrant reads b, trimmed of surrounding whitespace, as grant JSON when
// it is a JSON object, and as a bare credential otherwise. A grant must carry
// a non-empty credential, and empty text is an error.
func ParseGrant(b []byte) (Grant, error) {
	s := bytes.TrimSpace(b)
	if len(s) == 0 {
		return Grant{}, errEmptyCredential
	}
	if s[0] != '{' || !json.Valid(s) {
		return Grant{Credential: string(s)}, nil
	}
	var g Grant
	if err := json.Unmarshal(s, &g); err != nil {
		// s is valid JSON, so this is a type error, which names the
		// field but not its value.
		return Grant{}, fmt.Errorf("masque: grant JSON: %w", err)
	}
	if g.Credential == "" {
		return Grant{}, errors.New("masque: grant has no credential")
	}
	return g, nil
}

// GrantFile is a connect.CredentialSource that reads a grant JSON file, or a
// file holding the bare credential, on every call, so a rotated credential
// is picked up on the next attempt.
type GrantFile string

// Credential implements connect.CredentialSource.
func (f GrantFile) Credential(context.Context) (connect.Credential, error) {
	g, err := f.Grant()
	if err != nil {
		return nil, err
	}
	return token(g)
}

// Grant reads and parses the file.
func (f GrantFile) Grant() (Grant, error) {
	b, err := os.ReadFile(string(f))
	if err != nil {
		return Grant{}, fmt.Errorf("masque: %w", err)
	}
	return ParseGrant(b)
}

// GrantEnv is a connect.CredentialSource that reads grant JSON, or a bare
// credential, from an environment variable on every call.
type GrantEnv string

// Credential implements connect.CredentialSource.
func (e GrantEnv) Credential(context.Context) (connect.Credential, error) {
	g, err := e.Grant()
	if err != nil {
		return nil, err
	}
	return token(g)
}

// Grant reads and parses the variable. It fails when the variable is unset.
func (e GrantEnv) Grant() (Grant, error) {
	v, ok := os.LookupEnv(string(e))
	if !ok {
		return Grant{}, fmt.Errorf("masque: $%s is not set", string(e))
	}
	return ParseGrant([]byte(v))
}

func token(g Grant) (connect.Credential, error) {
	if g.Credential == "" {
		return nil, errEmptyCredential
	}
	return connect.BearerToken(g.Credential), nil
}
