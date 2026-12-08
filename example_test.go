// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"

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
	allowedAssignments := []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")}
	client, err := connect.New(connect.Config{
		MASQUE: masque.Config{
			Authority: "masque.example.net",
			VPC:       "example-namespace/example-vpc",
			// Accept only an assignment inside the VPC's own prefix.
			AssignmentPolicy: &masque.AssignmentPolicy{AllowedPrefixes: allowedAssignments},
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

	policy := netconfig.RoutePolicy{
		AllowedAddressPrefixes: allowedAssignments,
		AllowedPrefixes:        []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		var configured connect.Network
		for {
			var ev connect.Event
			select {
			case <-ctx.Done(): // Run has returned, or is about to
				return
			case ev = <-client.Events():
			}
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				if err := netconfig.ApplyWithPolicy(name, ev.Network, policy); err != nil {
					log.Print(err)
					cancel()
					return
				}
				configured = ev.Network
			case connect.StateDown:
				if configured.Address.IsValid() {
					if err := netconfig.Clear(name, configured); err != nil {
						log.Print(err)
						cancel()
						return
					}
					configured = connect.Network{}
				}
				log.Printf("reconnecting: %v", ev.Err)
			}
		}
	}()

	err = client.Run(ctx, dev)
	// Events is never closed, so stop the reader and wait for it, whether
	// Run returned because ctx ended or because of a terminal error.
	cancel()
	<-readerDone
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
