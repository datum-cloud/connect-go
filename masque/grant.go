// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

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

// ParseGrant reads b as grant JSON, or as a bare credential when it doesn't
// start with "{".
func ParseGrant(b []byte) (Grant, error) {
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, "{") {
		return Grant{Credential: s}, nil
	}
	var g Grant
	if err := json.Unmarshal([]byte(s), &g); err != nil {
		return Grant{}, fmt.Errorf("masque: grant JSON: %w", err)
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
		return nil, errors.New("masque: empty credential")
	}
	return connect.BearerToken(g.Credential), nil
}
