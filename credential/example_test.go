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
