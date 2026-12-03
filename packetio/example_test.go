// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package packetio_test

import (
	"context"
	"log"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/packetio"
)

// Example runs a client over a packet I/O device, as a VPN extension that
// receives a packet flow rather than an interface would. fromFlow and
// toFlow stand for the platform's packet flow.
func Example() {
	var (
		fromFlow <-chan []byte       // packets the platform hands over
		toFlow   func(packet []byte) // gives a packet back to the platform
	)

	driver, err := masque.New(masque.Config{Authority: "masque.example.net", VPC: "tenant-ns/prod"})
	if err != nil {
		log.Fatal(err)
	}
	defer driver.Close() // after Run returns; it releases the device reader
	client, err := connect.New(connect.Config{Driver: driver, Credential: credential.Env("MASQUE_TOKEN")})
	if err != nil {
		log.Fatal(err)
	}

	dev := packetio.New()
	defer dev.Close() // the device is the application's; the client never closes it

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for pkt := range fromFlow {
			// SendPacket copies pkt and blocks while its queue is full.
			if err := dev.SendPacket(ctx, pkt); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			pkt, err := dev.ReceivePacket(ctx) // pkt is ours to keep
			if err != nil {
				return
			}
			toFlow(pkt)
		}
	}()

	if err := client.Run(ctx, dev); err != nil {
		log.Fatal(err)
	}
}
