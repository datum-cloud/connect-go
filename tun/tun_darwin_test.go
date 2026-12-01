// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package tun_test

import (
	"net"
	"regexp"
	"testing"
	"time"

	"go.datum.net/connect-go/tun"
)

func TestCreateDarwin(t *testing.T) {
	requirePrivileged(t)
	dev, err := tun.Create("utun", 1280)
	if err != nil {
		t.Fatal(err)
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		t.Fatalf("Name: %v", err)
	}
	if !regexp.MustCompile(`^utun[0-9]+$`).MatchString(name) {
		t.Errorf("Name = %q, want utunN", name)
	}
	if got, err := dev.MTU(); err != nil || got != 1280 {
		t.Errorf("MTU = %d, %v; want 1280", got, err)
	}
	if iface, err := net.InterfaceByName(name); err != nil {
		t.Errorf("interface %s: %v", name, err)
	} else if iface.MTU != 1280 {
		t.Errorf("kernel MTU of %s = %d, want 1280", name, iface.MTU)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := net.InterfaceByName(name); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("interface %s still exists after Close", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
