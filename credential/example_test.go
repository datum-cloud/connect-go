// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package credential_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
)

// ExampleFunc asks application code for the bearer token, here one an app
// would load from the OS keychain.
func ExampleFunc() {
	src := credential.Func(func(context.Context) (connect.Credential, error) {
		return connect.BearerToken("token-from-keychain"), nil
	})
	cred, err := src.Credential(context.Background())
	if err != nil {
		fmt.Println(err)
		return
	}
	_, isBearer := cred.(connect.BearerToken)
	fmt.Println("bearer token:", isBearer)
	// Output: bearer token: true
}

// ExampleNewConnectorKey builds a client that signs a Connector key token
// for every attempt. An application reads the key's seed from a secret
// store; its ID is the hex of its public key, as the platform authorized
// it.
func ExampleNewConnectorKey() {
	seed := make([]byte, ed25519.SeedSize)
	keyID := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	src, err := credential.NewConnectorKey(credential.ConnectorKeyConfig{
		Seed:  seed,
		KeyID: keyID,
		VPC:   "tenant/vpc",
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = connect.New(connect.Config{
		MASQUE:     masque.Config{Authority: "gateway.example.com", VPC: "tenant/vpc"},
		Credential: src,
	})
	fmt.Println(err, src.Propagation())
	// Output: <nil> 30s
}
