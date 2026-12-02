// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

// ExampleClient joins a gVPC through the MASQUE provider: it creates a TUN
// interface, keeps the tunnel up, and applies the assigned network to the
// interface every time the tunnel comes up.
func ExampleClient() {
	client, err := connect.New(connect.Config{
		MASQUE: masque.Config{
			Authority: "masque.example.net",
			VPC:       "example-namespace/example-vpc",
		},
		Credential: masque.GrantFile("grant.json"), // reread on every attempt
	})
	if err != nil {
		log.Fatal(err)
	}
	dev, err := tun.Create("masque0", masque.InnerMTU)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()
	name, err := dev.Name()
	if err != nil {
		log.Fatal(err)
	}

	go func() {
		for ev := range client.Events() {
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				if err := netconfig.Apply(name, ev.Network); err != nil {
					log.Print(err)
				}
			case connect.StateDown:
				log.Printf("reconnecting: %v", ev.Err)
			}
		}
	}()

	err = client.Run(context.Background(), dev)
	switch {
	case errors.Is(err, connect.ErrRevoked):
		log.Fatal("sign in again: ", err)
	case errors.Is(err, connect.ErrReplaced):
		log.Fatal("another session took over: ", err)
	}
}

// ExampleNew shows that New checks the whole configuration up front: every
// problem it finds is an ErrInvalidConfig, which no retry will fix.
func ExampleNew() {
	_, err := connect.New(connect.Config{
		MASQUE:     masque.Config{Authority: "masque.example.net", VPC: "no-namespace"},
		Credential: credential.Static("token"),
	})
	fmt.Println("invalid:", errors.Is(err, connect.ErrInvalidConfig))

	_, err = connect.New(connect.Config{
		MASQUE: masque.Config{Authority: "masque.example.net", VPC: "example-namespace/example-vpc"},
	})
	fmt.Println("invalid:", errors.Is(err, connect.ErrInvalidConfig))

	client, err := connect.New(connect.Config{
		MASQUE:     masque.Config{Authority: "masque.example.net", VPC: "example-namespace/example-vpc"},
		Credential: credential.Static("token"),
	})
	fmt.Println("created:", client != nil && err == nil)

	// Output:
	// invalid: true
	// invalid: true
	// created: true
}
