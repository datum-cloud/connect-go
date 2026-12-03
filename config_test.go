// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

func TestNewInvalidConfig(t *testing.T) {
	src := credential.Static("token")
	tests := []struct {
		name string
		cfg  connect.Config
	}{
		{"missing authority", connect.Config{MASQUE: masque.Config{VPC: "ns/net"}, Credential: src}},
		{"missing VPC", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com"}, Credential: src}},
		{"VPC without a slash", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com", VPC: "no-slash"}, Credential: src}},
		{"VPC without a namespace", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com", VPC: "/net"}, Credential: src}},
		{"VPC without a name", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com", VPC: "ns/"}, Credential: src}},
		{"VPC with three parts", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com", VPC: "a/b/c"}, Credential: src}},
		{"unknown transport", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com", VPC: "ns/net", Transport: "h4"}, Credential: src}},
		{"missing credential source", connect.Config{MASQUE: masque.Config{Authority: "masque.example.com", VPC: "ns/net"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := connect.New(tt.cfg)
			if !errors.Is(err, connect.ErrInvalidConfig) {
				t.Errorf("New: err = %v, want ErrInvalidConfig", err)
			}
			if c != nil {
				t.Error("New returned a Client with its error")
			}
		})
	}
}

func TestNewCompleteConfig(t *testing.T) {
	c, err := connect.New(connect.Config{
		MASQUE:     masque.Config{Authority: "masque.example.com", VPC: "ns/net"},
		Credential: credential.Static("token"),
	})
	if err != nil || c == nil {
		t.Fatalf("New = %v, %v; want a Client", c, err)
	}
	if s := c.State(); s != connect.StateDown {
		t.Errorf("State = %s before Run, want down", s)
	}
}

// TestNewFromMASQUEConfigOnly builds a working client from nothing but a
// masque.Config and a credential source: the caller names no driver.
func TestNewFromMASQUEConfigOnly(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	cfg := p.Config()
	cfg.Transport = masque.TransportH3 // HTTP/2 needs masquetest.Main
	c, err := connect.New(connect.Config{MASQUE: cfg, Credential: credential.Static(p.Token())})
	if err != nil {
		t.Fatal(err)
	}
	dev := masquetest.NewDevice()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, dev) }()

	deadline := time.After(10 * time.Second)
	for up := false; !up; {
		select {
		case ev := <-c.Events():
			up = ev.State == connect.StateUp
		case <-deadline:
			t.Fatal("the client never came up")
		}
	}
	if nw, ok := c.Network(); !ok || nw.Prefix != masquetest.DefaultPrefix {
		t.Errorf("Network = %v, %v; want prefix %s", nw, ok, masquetest.DefaultPrefix)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return after cancel")
	}
}
