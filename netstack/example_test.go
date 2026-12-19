// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netstack_test

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/netstack"
)

// Example runs a client over a userspace device, without a TUN interface
// or root, and fetches a page from a workload in the VPC through it.
func Example() {
	client, err := connect.New(connect.Config{
		MASQUE:     masque.Config{Authority: "masque.example.net", VPC: "example-namespace/example-vpc"},
		Credential: credential.Env("MASQUE_TOKEN"),
	})
	if err != nil {
		log.Fatal(err)
	}

	dev, err := netstack.New(netstack.Options{
		// A DNS server in the VPC, for dialing by name.
		DNSServers: []netip.Addr{netip.MustParseAddr("2001:db8:1::53")},
		// Accept only an assignment and routes inside the VPC, as for
		// netconfig.ApplyWithPolicy.
		Policy: &netconfig.RoutePolicy{
			AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
			AllowedPrefixes:        []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close() // the device is the application's; the client never closes it

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Give the device the network of each Up and Fallback event. A Down
	// event needs nothing: the device keeps its address for the reconnect.
	go func() {
		for {
			select {
			case ev := <-client.Events():
				if ev.State == connect.StateUp || ev.State == connect.StateFallback {
					if err := dev.Apply(ev.Network); err != nil {
						log.Print(err)
						cancel()
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer cancel()
		// An HTTP client whose connections go through the tunnel. Its
		// dials wait for the first network.
		web := &http.Client{Transport: &http.Transport{DialContext: dev.DialContext}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://app.example/", nil)
		if err != nil {
			log.Print(err)
			return
		}
		resp, err := web.Do(req)
		if err != nil {
			log.Print(err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(os.Stdout, resp.Body)
	}()

	if err := client.Run(ctx, dev); err != nil {
		log.Fatal(err)
	}
}
