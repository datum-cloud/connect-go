// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// The tests in this file run a connect.Client against masquetest's provider
// to check the contract's Session scenarios and the MASQUE transport's
// network updates, packet rules and version negotiation, on each HTTP
// version.

// eachHTTP runs fn on HTTP/3 and on HTTP/2, with a provider built from opts
// and a configuration that uses that version only, so the client reports up
// and never a fallback.
func eachHTTP(t *testing.T, opts masquetest.Options, fn func(t *testing.T, p *masquetest.Provider, cfg masque.Config)) {
	t.Helper()
	for _, v := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
		t.Run(string(v), func(t *testing.T) {
			p := masquetest.New(t, opts)
			cfg := p.Config()
			cfg.HTTP = v
			fn(t, p, cfg)
		})
	}
}

// endRun waits for the harness's Run to return, and leaves its result for
// the harness's cleanup.
func (h *harness) endRun(t *testing.T) error {
	t.Helper()
	select {
	case err := <-h.done:
		h.done <- err
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Run didn't return")
		return nil
	}
}

// TestReplacedSessionEndsTheRun covers CORE-12 and SESSION-01: a session the
// provider ends with SESSION_END reason 1 reports replaced and ends the run
// with ErrReplaced, without a reconnect.
func TestReplacedSessionEndsTheRun(t *testing.T) {
	eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		h := start(t, cfg, credential.Static(p.Token()))
		_, next := h.wait(t, 0, isState(connect.StateUp))
		p.EndSessionWithReason(masquetest.ReasonReplaced)
		ev, _ := h.wait(t, next, isState(connect.StateReplaced))
		if !errors.Is(ev.Err, connect.ErrReplaced) {
			t.Errorf("replaced event error = %v", ev.Err)
		}
		if err := h.endRun(t); !errors.Is(err, connect.ErrReplaced) {
			t.Errorf("Run = %v, want an error wrapping ErrReplaced", err)
		}
		if h.client.State() != connect.StateReplaced {
			t.Errorf("state = %s, want replaced", h.client.State())
		}
		if got := p.Admitted(); len(got) != 1 {
			t.Errorf("provider admitted %v; a replaced client must not reconnect", got)
		}
	})
}

// A second client for the same connector takes the session over, and the
// provider tells the first, which sends another client ID, to stop.
func TestAnotherClientTakingOverReplacesThisOne(t *testing.T) {
	eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		first := start(t, cfg, credential.Static(p.Token()))
		first.wait(t, 0, isState(connect.StateUp))
		second := start(t, cfg, credential.Static(p.Token()))
		second.wait(t, 0, isState(connect.StateUp))
		first.wait(t, 0, isState(connect.StateReplaced))
		if err := first.endRun(t); !errors.Is(err, connect.ErrReplaced) {
			t.Errorf("first client's Run = %v, want ErrReplaced", err)
		}
		if second.client.State() != connect.StateUp {
			t.Errorf("the new client's state = %s, want up", second.client.State())
		}
	})
}

// TestSessionEndWithoutReplacementReconnects covers SESSION-03 and
// SESSION-09: a session ended with reason 0, 3 or an unknown one, with bytes
// after the reason, with an empty capsule, with no SESSION_END at all, or by
// a reset reports down and reconnects.
func TestSessionEndWithoutReplacementReconnects(t *testing.T) {
	ends := map[string]func(p *masquetest.Provider){
		"reason 0":                 func(p *masquetest.Provider) { p.EndSessionWithReason(masquetest.ReasonNone) },
		"reason 3":                 func(p *masquetest.Provider) { p.EndSessionWithReason(masquetest.ReasonNewerSession) },
		"unknown reason":           func(p *masquetest.Provider) { p.EndSessionWithReason(4242) },
		"bytes after the reason":   func(p *masquetest.Provider) { p.EndSessionWithValue([]byte{0, 0xde, 0xad, 0xbe, 0xef}) },
		"empty capsule":            func(p *masquetest.Provider) { p.EndSessionWithValue([]byte{}) },
		"no SESSION_END":           func(p *masquetest.Provider) { p.EndSession() },
		"reset":                    func(p *masquetest.Provider) { p.ResetSession() },
		"reason 0 in a long form":  func(p *masquetest.Provider) { p.EndSessionWithValue([]byte{0x40, 0x00}) },
		"unknown reason, 4 bytes ": func(p *masquetest.Provider) { p.EndSessionWithValue([]byte{0x80, 0, 0x10, 0}) },
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
				h := start(t, cfg, credential.Static(p.Token()))
				_, next := h.wait(t, 0, isState(connect.StateUp))
				end(p)
				down, next := h.wait(t, next, isState(connect.StateDown))
				if errors.Is(down.Err, connect.ErrReplaced) {
					t.Errorf("down error = %v; the session wasn't replaced", down.Err)
				}
				h.wait(t, next, isState(connect.StateUp))
				if got := h.client.Stats().Reconnects; got != 1 {
					t.Errorf("Reconnects = %d, want 1", got)
				}
				if h.client.State() == connect.StateReplaced {
					t.Error("the client stopped as replaced")
				}
			})
		})
	}
}

// TestSessionEndWithReason2FetchesTheCredentialAgain covers the wire half of
// SESSION-02: the provider ending a session because its credential was
// retired makes the client report down with CredentialRefused, fetch the
// credential again and connect with the new one.
func TestSessionEndWithReason2FetchesTheCredentialAgain(t *testing.T) {
	eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		src := credential.Func(func(context.Context) (connect.Credential, error) { return connect.BearerToken(p.Token()), nil })
		h := start(t, cfg, src)
		_, next := h.wait(t, 0, isState(connect.StateUp))
		p.SetToken("rotated") // the old credential is retired
		p.EndSessionWithReason(masquetest.ReasonCredential)
		down, next := h.wait(t, next, isState(connect.StateDown))
		if !errors.Is(down.Err, connect.ErrCredentialRefused) {
			t.Errorf("down error = %v, want CredentialRefused", down.Err)
		}
		h.wait(t, next, isState(connect.StateUp))
		reqs := p.Requests()
		if got := reqs[len(reqs)-1].Header.Get("Authorization"); got != "Bearer rotated" {
			t.Errorf("the new session used %q, want the rotated credential", got)
		}
	})
}

// eachH3ReaderOrder runs fn on HTTP/3 once with each of the session's two
// readers, the stream's and the datagrams', forced to learn first that the
// session's stream ended, and checks that fn ended a session in that order.
func eachH3ReaderOrder(t *testing.T, fn func(t *testing.T, p *masquetest.Provider, cfg masque.Config)) {
	t.Helper()
	orders := []struct {
		name  string
		order masque.H3ReaderOrder
	}{
		{"stream reader first", masque.StreamReaderFirst},
		{"datagram reader first", masque.DatagramReaderFirst},
	}
	for _, o := range orders {
		t.Run(o.name, func(t *testing.T) {
			p := masquetest.New(t, masquetest.Options{})
			cfg := p.Config()
			cfg.HTTP = masque.HTTPH3
			cfg, forced := masque.WithH3ReaderOrder(cfg, o.order)
			fn(t, p, cfg)
			waitUntil(t, "a session to end with the "+o.name, func() bool { return forced() > 0 })
		})
	}
}

// TestSessionEndIsTheSameInEitherH3ReaderOrder checks that the reason an
// HTTP/3 session ended doesn't depend on which of its readers learns first
// that the stream ended: reason 1 ends the run with ErrReplaced, reason 2
// reports CredentialRefused and fetches the credential again, and a reset
// without a reason reconnects.
func TestSessionEndIsTheSameInEitherH3ReaderOrder(t *testing.T) {
	t.Run("reason 1", func(t *testing.T) {
		eachH3ReaderOrder(t, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
			h := start(t, cfg, credential.Static(p.Token()))
			_, next := h.wait(t, 0, isState(connect.StateUp))
			p.EndSessionWithReason(masquetest.ReasonReplaced)
			ev, _ := h.wait(t, next, isState(connect.StateReplaced))
			if !errors.Is(ev.Err, connect.ErrReplaced) {
				t.Errorf("replaced event error = %v", ev.Err)
			}
			if err := h.endRun(t); !errors.Is(err, connect.ErrReplaced) {
				t.Errorf("Run = %v, want an error wrapping ErrReplaced", err)
			}
			if got := p.Admitted(); len(got) != 1 {
				t.Errorf("provider admitted %v; a replaced client must not reconnect", got)
			}
		})
	})
	t.Run("reason 2", func(t *testing.T) {
		eachH3ReaderOrder(t, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
			var fetches atomic.Int32
			src := credential.Func(func(context.Context) (connect.Credential, error) {
				fetches.Add(1)
				return connect.BearerToken(p.Token()), nil
			})
			h := start(t, cfg, src)
			_, next := h.wait(t, 0, isState(connect.StateUp))
			before := fetches.Load()
			p.SetToken("rotated") // the old credential is retired
			p.EndSessionWithReason(masquetest.ReasonCredential)
			down, next := h.wait(t, next, isState(connect.StateDown))
			if !errors.Is(down.Err, connect.ErrCredentialRefused) {
				t.Errorf("down error = %v, want CredentialRefused", down.Err)
			}
			h.wait(t, next, isState(connect.StateUp))
			if got := fetches.Load(); got <= before {
				t.Errorf("the credential was fetched %d times before the end and %d after; want it fetched again", before, got)
			}
			reqs := p.Requests()
			if got := reqs[len(reqs)-1].Header.Get("Authorization"); got != "Bearer rotated" {
				t.Errorf("the new session used %q, want the rotated credential", got)
			}
		})
	})
	t.Run("reset", func(t *testing.T) {
		eachH3ReaderOrder(t, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
			h := start(t, cfg, credential.Static(p.Token()))
			_, next := h.wait(t, 0, isState(connect.StateUp))
			p.ResetSession()
			down, next := h.wait(t, next, isState(connect.StateDown))
			if errors.Is(down.Err, connect.ErrReplaced) || errors.Is(down.Err, connect.ErrCredentialRefused) {
				t.Errorf("down error = %v; the provider gave no reason", down.Err)
			}
			h.wait(t, next, isState(connect.StateUp))
			if got := h.client.Stats().Reconnects; got != 1 {
				t.Errorf("Reconnects = %d, want 1", got)
			}
		})
	})
}

// TestClientIDStaysTheSameForAClient covers SESSION-08: every session of a
// client, on either HTTP version and across reconnects, carries the same
// galactic-client-id, and another client sends a different one.
func TestClientIDStaysTheSameForAClient(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	cfg := p.Config()
	cfg.H3Retry = 100 * time.Millisecond
	h := start(t, cfg, credential.Static(p.Token()))
	_, next := h.wait(t, 0, isState(connect.StateFallback)) // HTTP/3 refused, HTTP/2 serves
	p.RefuseHTTP3(0)
	_, next = h.wait(t, next, isState(connect.StateUp)) // the move back to HTTP/3
	p.EndSession()
	h.wait(t, next, isState(connect.StateDown))
	h.wait(t, next, isState(connect.StateUp)) // a reconnect

	ids := map[string]bool{}
	protocols := map[string]bool{}
	for _, r := range p.Requests() {
		id := r.Header.Get("Galactic-Client-Id")
		ids[id] = true
		protocols[r.HTTP] = true
		if raw, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(raw) != 16 || len(id) != 22 {
			t.Errorf("client ID %q isn't 16 random bytes in unpadded base64url", id)
		}
	}
	if len(ids) != 1 || !protocols["h3"] || !protocols["h2"] || len(p.Requests()) < 4 {
		t.Errorf("%d client IDs over %d requests on %v, want one ID over HTTP/3 and HTTP/2", len(ids), len(p.Requests()), protocols)
	}

	other := masquetest.New(t, masquetest.Options{})
	oh := start(t, other.Config(), credential.Static(other.Token()))
	oh.wait(t, 0, isState(connect.StateUp))
	got := other.Requests()[0].Header.Get("Galactic-Client-Id")
	if ids[got] {
		t.Errorf("a new client sent the same client ID %q", got)
	}
}

// TestRequestsCarryTheContractVersion covers MASQUE-23 and MASQUE-24: every
// request carries the version the SDK reports, the SDK build version is
// optional, and a provider that supports the version admits the client.
func TestRequestsCarryTheContractVersion(t *testing.T) {
	eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		h := start(t, cfg, credential.Static(p.Token()))
		h.wait(t, 0, isState(connect.StateUp))
		for _, r := range p.Requests() {
			if got := r.Header.Get("Galactic-Contract-Version"); got != connect.ContractVersion {
				t.Errorf("%s request carried contract version %q, want %q", r.HTTP, got, connect.ContractVersion)
			}
			// A test binary has no connect-go build version to send; the
			// provider must not need one.
			if v := r.Header.Get("Galactic-Sdk-Version"); v != "" {
				t.Logf("%s request carried SDK version %q", r.HTTP, v)
			}
		}
	})
}

// TestRefusedContractVersionIsTerminal covers MASQUE-25: a 400 with a
// galactic-contract-versions header reports incompatible, ends the run with
// IncompatibleContract carrying the supported versions, and neither tries
// HTTP/2 nor retries.
func TestRefusedContractVersionIsTerminal(t *testing.T) {
	supported := []string{"0.3", "1.0"}
	for _, v := range []masque.HTTP{masque.HTTPAuto, masque.HTTPH3, masque.HTTPH2} {
		t.Run(string(v), func(t *testing.T) {
			p := masquetest.New(t, masquetest.Options{ContractVersions: supported})
			cfg := p.Config()
			cfg.HTTP = v
			h := start(t, cfg, credential.Static(p.Token()))
			ev, _ := h.wait(t, 0, isState(connect.StateIncompatible))
			if !errors.Is(ev.Err, connect.ErrIncompatibleContract) {
				t.Fatalf("incompatible event error = %v", ev.Err)
			}
			ie, ok := errors.AsType[*connect.IncompatibleContractError](ev.Err)
			if !ok || !slices.Equal(ie.Supported, supported) || ie.Version != connect.ContractVersion {
				t.Errorf("error = %+v, want the SDK's version and the provider's %v", ie, supported)
			}
			if err := h.endRun(t); !errors.Is(err, connect.ErrIncompatibleContract) {
				t.Errorf("Run = %v, want ErrIncompatibleContract", err)
			}
			if h.client.State() != connect.StateIncompatible {
				t.Errorf("state = %s", h.client.State())
			}
			time.Sleep(200 * time.Millisecond) // a retry would have come by now
			reqs := p.Requests()
			if len(reqs) != 1 || reqs[0].Status != http.StatusBadRequest {
				t.Errorf("%d requests, want one 400: no other HTTP version, no retry", len(reqs))
			}
			if got := states(h.snapshot()); slices.Contains(got, connect.StateDown) {
				t.Errorf("states %v; an incompatible provider is not a down tunnel to retry", got)
			}
		})
	}
}

// TestNetworkUpdatesReachTheCaller covers MASQUE-20 and MASQUE-21: new routes
// and a new assignment during a session are reported with the current state
// without a reconnect, the packet rules follow at once, and an assignment
// without an IPv6 prefix ends the session so the client reconnects.
func TestNetworkUpdatesReachTheCaller(t *testing.T) {
	eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		h := start(t, cfg, credential.Static(p.Token()))
		first, next := h.wait(t, 0, isState(connect.StateUp))
		h.ping(t, first.Network.Address, 1)

		// New routes.
		newRoutes := []netip.Prefix{netip.MustParsePrefix("fd20:0:ff::/48"), netip.MustParsePrefix("fd30::/48")}
		if err := p.Advertise(newRoutes); err != nil {
			t.Fatal(err)
		}
		ev, next := h.wait(t, next, func(ev connect.Event) bool {
			return ev.State == connect.StateUp && len(ev.Network.Routes) == 2
		})
		if !slices.Equal(ev.Network.Routes, newRoutes) || ev.Network.Address != first.Network.Address {
			t.Errorf("update = %v, want the new routes and the same address", ev.Network)
		}
		if nw, _ := h.client.Network(); len(nw.Routes) != 2 {
			t.Errorf("Network() = %v, want it to hold the update", nw)
		}
		h.dev.Send(masquetest.EchoRequest(ev.Network.Address, netip.MustParseAddr("fd30::1"), 7, 2))
		h.waitReply(t, 2)

		// Repeating it changes nothing the caller sees.
		if err := p.Advertise(newRoutes); err != nil {
			t.Fatal(err)
		}

		// A new prefix: its address is the source now, the old one is dropped.
		newPrefix := netip.MustParsePrefix("fd00:0:9::/96")
		if err := p.Assign(newPrefix); err != nil {
			t.Fatal(err)
		}
		ev, next = h.wait(t, next, func(ev connect.Event) bool {
			return ev.State == connect.StateUp && ev.Network.Prefix == newPrefix
		})
		if ev.Network.Address != netip.MustParseAddr("fd00:0:9::1") {
			t.Errorf("address = %s, want fd00:0:9::1", ev.Network.Address)
		}
		dropped := h.client.Stats().Dropped
		h.dev.Send(masquetest.EchoRequest(first.Network.Address, workload, 7, 3)) // the old prefix
		waitUntil(t, "the old prefix's packet to be dropped", func() bool { return h.client.Stats().Dropped == dropped+1 })
		h.ping(t, ev.Network.Address, 4)

		for _, e := range h.snapshot() {
			if e.State == connect.StateDown {
				t.Fatalf("an update went through a reconnect: %v", states(h.snapshot()))
			}
		}
		if got := h.client.Stats().Reconnects; got != 0 {
			t.Errorf("Reconnects = %d, want 0", got)
		}
		upEvents := 0
		for _, e := range h.snapshot() {
			if e.State == connect.StateUp {
				upEvents++
			}
		}
		if upEvents != 3 {
			t.Errorf("%d up events, want 3: the repeated advertisement must not add one", upEvents)
		}

		// An assignment without an IPv6 prefix ends the session.
		if err := p.AssignIPv4(netip.MustParsePrefix("192.0.2.0/24")); err != nil {
			t.Fatal(err)
		}
		down, next := h.wait(t, next, isState(connect.StateDown))
		if !errors.Is(down.Err, connect.ErrNoAssignment) {
			t.Errorf("down error = %v, want NoAssignment", down.Err)
		}
		h.wait(t, next, isState(connect.StateUp))
	})
}

// TestEventRoutesDoNotAliasTheClient checks that the routes of an up event
// belong to the reader: changing them changes neither what Client.Network
// reports nor the network the transport compares provider updates with, so
// a later update to exactly those routes is still reported as a change.
func TestEventRoutesDoNotAliasTheClient(t *testing.T) {
	eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		h := start(t, cfg, credential.Static(p.Token()))
		up, next := h.wait(t, 0, isState(connect.StateUp))
		if !slices.Equal(up.Network.Routes, masquetest.DefaultRoutes) {
			t.Fatalf("up routes = %v, want %v", up.Network.Routes, masquetest.DefaultRoutes)
		}

		changed := netip.MustParsePrefix("fd30::/48")
		up.Network.Routes[0] = changed
		if nw, ok := h.client.Network(); !ok || !slices.Equal(nw.Routes, masquetest.DefaultRoutes) {
			t.Errorf("Network() = %v, %v after the event's routes changed; want the assigned routes %v", nw, ok, masquetest.DefaultRoutes)
		}

		// The provider now advertises the routes the reader wrote into the
		// event. That is a change from what was assigned, so it is reported.
		if err := p.Advertise([]netip.Prefix{changed}); err != nil {
			t.Fatal(err)
		}
		ev, _ := h.wait(t, next, isState(connect.StateUp))
		if !slices.Equal(ev.Network.Routes, []netip.Prefix{changed}) {
			t.Errorf("update routes = %v, want [%s]", ev.Network.Routes, changed)
		}
		if nw, _ := h.client.Network(); !slices.Equal(nw.Routes, []netip.Prefix{changed}) {
			t.Errorf("Network() = %v after the update, want routes [%s]", nw, changed)
		}
	})
}

// waitReply waits for the echo reply with sequence number seq.
func (h *harness) waitReply(t *testing.T, seq int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		pkt, err := h.dev.Receive(ctx)
		if err != nil {
			t.Fatalf("no echo reply %d: %v", seq, err)
		}
		if got, ok := masquetest.EchoReply(pkt, 7); ok && got == seq {
			return
		}
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitForSent waits until the client has counted want packets as sent. An
// echo reply can reach the device before the goroutine that wrote the
// request counts it, so a test samples PacketsOut through this rather than
// straight after a ping.
func waitForSent(t *testing.T, h *harness, want uint64) connect.Stats {
	t.Helper()
	var got connect.Stats
	waitUntil(t, fmt.Sprintf("PacketsOut to reach %d", want), func() bool {
		got = h.client.Stats()
		return got.PacketsOut >= want
	})
	if got.PacketsOut != want {
		t.Fatalf("PacketsOut = %d, want %d", got.PacketsOut, want)
	}
	return got
}

// TestPacketsOutsideTheRoutesAreDropped covers MASQUE-22 on both HTTP
// versions: a packet to a destination outside the routes isn't sent, and
// counts as dropped, not as sent.
func TestPacketsOutsideTheRoutesAreDropped(t *testing.T) {
	unrouted := netip.MustParseAddr("fd30::1")
	var (
		mu      sync.Mutex
		reached []netip.Addr // the destination of each packet the provider received
	)
	opts := masquetest.Options{Handler: func(pkt []byte) [][]byte {
		if len(pkt) >= 40 {
			mu.Lock()
			reached = append(reached, netip.AddrFrom16([16]byte(pkt[24:40])))
			mu.Unlock()
		}
		return masquetest.EchoResponder(pkt)
	}}
	eachHTTP(t, opts, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		mu.Lock()
		reached = nil
		mu.Unlock()

		h := start(t, cfg, credential.Static(p.Token()))
		up, _ := h.wait(t, 0, isState(connect.StateUp))
		// The test device sends nothing but the test's own packets, so the
		// first ping is the only packet sent so far.
		h.ping(t, up.Network.Address, 1)
		before := waitForSent(t, h, 1)

		h.dev.Send(masquetest.EchoRequest(up.Network.Address, unrouted, 7, 2)) // no route
		// The driver handles device packets in order, so once the drop is
		// counted the client has finished with the unrouted packet.
		waitUntil(t, "the unrouted packet to be dropped", func() bool { return h.client.Stats().Dropped == before.Dropped+1 })
		if got := h.client.Stats(); got.PacketsOut != before.PacketsOut {
			t.Errorf("PacketsOut %d -> %d: a dropped packet counted as sent", before.PacketsOut, got.PacketsOut)
		}

		h.ping(t, up.Network.Address, 3)
		if got := waitForSent(t, h, before.PacketsOut+1); got.Dropped != before.Dropped+1 {
			t.Errorf("Dropped %d -> %d after a routed packet, want %d", before.Dropped, got.Dropped, before.Dropped+1)
		}
		// The routed packet sent after the unrouted one has been answered,
		// so the provider has handled everything the client sent.
		mu.Lock()
		defer mu.Unlock()
		if slices.Contains(reached, unrouted) {
			t.Errorf("the provider received the unrouted packet to %s: %v", unrouted, reached)
		}
		if n := len(reached); n != 2 {
			t.Errorf("the provider received %d packets, want 2 (the routed pings): %v", n, reached)
		}
	})
}

// TestReceivedPacketsOutsideThePrefixAreDropped covers MASQUE-26: a packet
// the provider delivers to an address outside the assigned prefix isn't
// given to the device, and counts as dropped.
func TestReceivedPacketsOutsideThePrefixAreDropped(t *testing.T) {
	stray := netip.MustParseAddr("fd00:0:7::1")
	opts := masquetest.Options{Handler: func(pkt []byte) [][]byte {
		replies := masquetest.EchoResponder(pkt)
		for _, r := range replies {
			bad := append([]byte(nil), r...)
			copy(bad[24:40], stray.AsSlice()) // the destination, outside the prefix
			return [][]byte{bad, r}
		}
		return nil
	}}
	eachHTTP(t, opts, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		h := start(t, cfg, credential.Static(p.Token()))
		up, _ := h.wait(t, 0, isState(connect.StateUp))
		h.ping(t, up.Network.Address, 1)
		waitUntil(t, "the stray packet to be counted", func() bool { return h.client.Stats().Dropped == 1 })
		if got := h.client.Stats(); got.PacketsIn != 1 {
			t.Errorf("PacketsIn = %d, want 1: only the packet to the prefix", got.PacketsIn)
		}
	})
}

// TestNoAssignmentRetries covers MASQUE-27: a session that assigns no IPv6
// prefix within the wait reports down with NoAssignment and retries.
func TestNoAssignmentRetries(t *testing.T) {
	restore := masque.ShortenNetworkWaits(150*time.Millisecond, 50*time.Millisecond)
	defer restore()
	eachHTTP(t, masquetest.Options{NoAssignment: true}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		h := start(t, cfg, credential.Static(p.Token()))
		down, next := h.wait(t, 0, isState(connect.StateDown))
		if !errors.Is(down.Err, connect.ErrNoAssignment) {
			t.Errorf("down error = %v, want NoAssignment", down.Err)
		}
		h.wait(t, next, isState(connect.StateConnecting))
		h.wait(t, next, isState(connect.StateDown))
		if h.client.State() == connect.StateUp {
			t.Error("a session without an assignment reported up")
		}
	})
}

// TestMoveBackToHTTP3WithoutTraffic covers SESSION-04 on the wire: the
// provider ends the HTTP/2 session with reason 3 as it admits the HTTP/3 one,
// and a tunnel that carries no packets stays up, with no reconnect.
func TestMoveBackToHTTP3WithoutTraffic(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	cfg := p.Config()
	cfg.H3Retry = 100 * time.Millisecond
	h := start(t, cfg, credential.Static(p.Token()))
	_, next := h.wait(t, 0, isState(connect.StateFallback))

	p.RefuseHTTP3(0)
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if up.Path.Transport != "h3" {
		t.Errorf("path after the move = %+v", up.Path)
	}
	time.Sleep(300 * time.Millisecond)
	if got := states(h.snapshot()); slices.Contains(got, connect.StateDown) {
		t.Errorf("states %v: the end of the HTTP/2 session must not reconnect a moved tunnel", got)
	}
	if got := p.Admitted(); !slices.Equal(got, []string{"h2", "h3"}) {
		t.Errorf("provider admitted %v, want [h2 h3]", got)
	}
}

// TestMoveBackToADifferentNetwork covers SESSION-06: a move that completes
// with another network reports it, and the packet rules switch to it at once.
func TestMoveBackToADifferentNetwork(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	cfg := p.Config()
	cfg.H3Retry = 100 * time.Millisecond
	h := start(t, cfg, credential.Static(p.Token()))
	fb, next := h.wait(t, 0, isState(connect.StateFallback))
	h.ping(t, fb.Network.Address, 1)

	newPrefix := netip.MustParsePrefix("fd00:0:5::/96")
	p.SetNetwork(newPrefix, masquetest.DefaultRoutes)
	p.RefuseHTTP3(0)
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if up.Network.Prefix != newPrefix || up.Path.Transport != "h3" {
		t.Fatalf("up after the move = %+v, want the new prefix on h3", up)
	}
	dropped := h.client.Stats().Dropped
	h.dev.Send(masquetest.EchoRequest(fb.Network.Address, workload, 7, 2)) // the old prefix
	waitUntil(t, "the old prefix's packet to be dropped", func() bool { return h.client.Stats().Dropped == dropped+1 })
	h.ping(t, up.Network.Address, 3)
	if got := states(h.snapshot()); slices.Contains(got, connect.StateDown) {
		t.Errorf("states %v: the move must not reconnect", got)
	}
}

// TestNetworkChangeDuringAMove covers SESSION-07: a change of the host's
// network while a move is in progress ends both sessions and reconnects at
// once.
func TestNetworkChangeDuringAMove(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{RouteDelay: time.Second})
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	cfg := p.Config()
	cfg.H3Retry = 50 * time.Millisecond
	h := start(t, cfg, credential.Static(p.Token()))
	_, next := h.wait(t, 0, isState(connect.StateFallback))

	p.RefuseHTTP3(0)
	// The move's HTTP/3 session is admitted at once and then waits a second
	// for routes.
	waitUntil(t, "the move's HTTP/3 request", func() bool { return len(p.Admitted()) == 2 })
	h.client.NetworkChanged()
	down, next := h.wait(t, next, isState(connect.StateDown))
	if !errors.Is(down.Err, connect.ErrNetworkChanged) {
		t.Errorf("down error = %v, want NetworkChanged", down.Err)
	}
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if up.Path.Transport != "h3" {
		t.Errorf("path after the reconnect = %+v, want HTTP/3, which the network change stopped skipping", up.Path)
	}
}

// TestMalformedAndOversizedCapsulesEndTheSession covers MASQUE-18 on both
// HTTP versions: a malformed capsule, and one longer than 64 KiB, end the
// session so the client reconnects, while one of exactly 64 KiB, of a type
// the client doesn't know, is ignored.
func TestMalformedAndOversizedCapsulesEndTheSession(t *testing.T) {
	big := func(n int) []byte {
		b := quicvarint.Append(nil, 0x2a)
		b = quicvarint.Append(b, uint64(n))
		return append(b, make([]byte, n)...)
	}
	t.Run("a capsule of 64 KiB is ignored", func(t *testing.T) {
		eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
			h := start(t, cfg, credential.Static(p.Token()))
			up, _ := h.wait(t, 0, isState(connect.StateUp))
			if err := p.SendCapsule(big(64 * 1024)); err != nil {
				t.Fatal(err)
			}
			h.ping(t, up.Network.Address, 1)
			if got := h.client.Stats().Reconnects; got != 0 {
				t.Errorf("Reconnects = %d, want 0", got)
			}
		})
	})
	bad := map[string][]byte{
		"longer than 64 KiB":                      big(64*1024 + 1)[:8], // the header is enough
		"a DATAGRAM capsule without a context ID": {0x00, 0x00},
		"an ADDRESS_ASSIGN with a short address":  {0x01, 0x03, 0x00, 0x06, 0xfd},
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			eachHTTP(t, masquetest.Options{}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
				h := start(t, cfg, credential.Static(p.Token()))
				_, next := h.wait(t, 0, isState(connect.StateUp))
				if err := p.SendCapsule(raw); err != nil {
					t.Fatal(err)
				}
				down, next := h.wait(t, next, isState(connect.StateDown))
				if down.Err == nil {
					t.Error("down without an error")
				}
				h.wait(t, next, isState(connect.StateUp))
			})
		})
	}
}
