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
	runDone := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		var configured connect.Network
		// Run sends no event when ctx ends, and a terminal event is not Down,
		// so clear what is still configured once Run has returned.
		defer func() {
			if configured.Address.IsValid() {
				if err := netconfig.Clear(name, configured); err != nil {
					log.Print(err)
				}
			}
		}()
		// handle applies or clears the network for one event. It returns false
		// when that fails, after cancelling ctx to stop Run.
		handle := func(ev connect.Event) bool {
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				if err := netconfig.ApplyWithPolicy(name, ev.Network, policy); err != nil {
					log.Print(err)
					cancel()
					return false
				}
				configured = ev.Network
			case connect.StateDown:
				if configured.Address.IsValid() {
					nw := configured
					configured = connect.Network{}
					if err := netconfig.Clear(name, nw); err != nil {
						log.Print(err)
						cancel()
						return false
					}
				}
				log.Printf("reconnecting: %v", ev.Err)
			}
			return true
		}
		for {
			select {
			case ev := <-client.Events():
				if !handle(ev) {
					return
				}
			case <-runDone:
				// Run has returned and sends nothing more. Take the events it
				// sent before it returned, such as a terminal Replaced.
				for {
					select {
					case ev := <-client.Events():
						if !handle(ev) {
							return
						}
					default:
						return
					}
				}
			}
		}
	}()

	err = client.Run(ctx, dev)
	// Events is never closed, so tell the reader that Run has returned and
	// wait for it, whether ctx ended or Run stopped on a terminal error.
	close(runDone)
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
