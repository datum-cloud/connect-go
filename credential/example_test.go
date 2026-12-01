// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package credential_test

import (
	"context"
	"fmt"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
)

// ExampleFunc supplies a credential of any type, here a WireGuard key pair
// that an app would load from the OS keychain.
func ExampleFunc() {
	src := credential.Func(func(context.Context) (connect.Credential, error) {
		return connect.KeyPair{Public: [32]byte{1, 2, 3}}, nil
	})
	cred, err := src.Credential(context.Background())
	if err != nil {
		fmt.Println(err)
		return
	}
	_, isKeyPair := cred.(connect.KeyPair)
	fmt.Println("key pair:", isKeyPair)
	// Output: key pair: true
}
