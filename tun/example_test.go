// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package tun_test

import (
	"log"

	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/tun"
)

// ExampleCreate creates a TUN interface for a tunnel. On Linux it needs
// CAP_NET_ADMIN and /dev/net/tun; on macOS pass "utun", and the kernel picks
// the number.
func ExampleCreate() {
	dev, err := tun.Create("masque0", masque.InnerMTU)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()

	name, err := dev.Name()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("created %s; pass it to connect.Client.Run", name)
}

// ExampleFromFD wraps the TUN descriptor that an OS VPN framework hands
// over, such as the utun descriptor of a macOS NetworkExtension packet
// tunnel provider.
func ExampleFromFD() {
	const fd = 3 // as handed over by the framework

	dev, err := tun.FromFD(fd, masque.InnerMTU)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close()
}
