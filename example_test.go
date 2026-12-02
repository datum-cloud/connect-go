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
	driver, err := masque.New(masque.Config{
		Authority:        "masque.example.net",
		VPC:              "tenant-namespace/vpc",
		AssignmentPolicy: &masque.AssignmentPolicy{AllowedPrefixes: allowedAssignments},
	})
	if err != nil {
		log.Fatal(err)
	}
	// Close stops the driver's device reader. Deferred calls run after Run
	// returns, as Close requires.
	defer driver.Close()
	client, err := connect.New(connect.Config{
		Driver:     driver,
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
	go func() {
		var configured connect.Network
		for ev := range client.Events() {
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
	switch {
	case errors.Is(err, connect.ErrRevoked):
		log.Fatal("sign in again: ", err)
	case errors.Is(err, connect.ErrReplaced):
		log.Fatal("another session took over: ", err)
	}
}

// oneShotDriver is a minimal Driver: it reports a network, counts one
// packet, and ends the way a remote end ends a replaced session.
type oneShotDriver struct{}

func (oneShotDriver) Run(_ context.Context, _ connect.Device, cred connect.Credential, r connect.Reporter) error {
	if _, ok := cred.(connect.BearerToken); !ok {
		return fmt.Errorf("want a bearer token, got %T", cred)
	}
	r.Up(connect.Network{
		Prefix:  netip.MustParsePrefix("fd00:0:1::/96"),
		Address: netip.MustParseAddr("fd00:0:1::1"),
		MTU:     1280,
	}, connect.Path{Transport: "example"})
	r.Sent(1280)
	return connect.ErrReplaced
}

// ExampleDriver shows the contract between a Driver and the Client: the
// driver reports what it was assigned and what it forwarded, and its error
// decides what the Client does next.
func ExampleDriver() {
	client, err := connect.New(connect.Config{
		Driver:     oneShotDriver{},
		Credential: credential.Static("token"),
	})
	if err != nil {
		log.Fatal(err)
	}

	err = client.Run(context.Background(), nil) // this driver needs no device
	fmt.Println("replaced:", errors.Is(err, connect.ErrReplaced))

drain:
	for {
		select {
		case ev := <-client.Events():
			if ev.Network.Address.IsValid() {
				fmt.Println(ev.State, ev.Network.Address)
			} else {
				fmt.Println(ev.State)
			}
		default:
			break drain
		}
	}
	fmt.Println("bytes sent:", client.Stats().BytesOut)

	// Output:
	// replaced: true
	// connecting
	// up fd00:0:1::1
	// replaced
	// bytes sent: 1280
}
