// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque/masquetest"
)

// runningClient is a Client running over a device until stop.
type runningClient struct {
	cancel  context.CancelFunc
	done    chan error
	up      chan connect.Network
	stopped bool
}

func runClient(t *testing.T, p *masquetest.Provider, dev connect.Device) *runningClient {
	t.Helper()
	client, err := connect.New(connect.Config{
		MASQUE:     p.Config(),
		Credential: credential.Static(p.Token()),
		Backoff:    connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond},
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &runningClient{cancel: cancel, done: make(chan error, 1), up: make(chan connect.Network, 1)}
	go func() {
		for {
			select {
			case ev := <-client.Events():
				if ev.State == connect.StateUp {
					select {
					case c.up <- ev.Network:
					default:
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { c.done <- client.Run(ctx, dev) }()
	t.Cleanup(func() { c.stop(t) })
	return c
}

func (c *runningClient) waitUp(t *testing.T) netip.Addr {
	t.Helper()
	select {
	case nw := <-c.up:
		return nw.Address
	case <-time.After(10 * time.Second):
		t.Fatal("the tunnel didn't come up")
		return netip.Addr{}
	}
}

// stop cancels Run and waits for it to return.
func (c *runningClient) stop(t *testing.T) {
	t.Helper()
	if c.stopped {
		return
	}
	c.stopped = true
	c.cancel()
	select {
	case err := <-c.done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return promptly after cancel")
	}
}
