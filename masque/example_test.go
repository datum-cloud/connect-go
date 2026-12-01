// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"go.datum.net/connect-go/masque"
)

// ExampleParseGrant reads the JSON that the grant authority's `grant
// create` prints. The VPC it names can be used as Config.VPC.
func ExampleParseGrant() {
	g, err := masque.ParseGrant([]byte(`{"connector":"3f6c2a9e","credential":"s3cret","vpc":"tenant-ns/prod"}`))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(g.VPC)
	// Output: tenant-ns/prod
}

// ExampleDial opens one CONNECT-IP session over HTTP/3, without a
// connect.Client, and prints what the provider assigned.
func ExampleDial() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := masque.Dial(ctx, masque.Config{
		Authority: "masque.example.net",
		VPC:       "tenant-ns/prod",
	}, masque.TransportH3, "bearer-token")
	if err != nil {
		log.Fatal(err)
	}
	defer sess.Close()
	fmt.Println(sess.Network())
}
