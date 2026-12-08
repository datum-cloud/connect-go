// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/core"
)

// step is what one fake driver Run does.
type step func(ctx context.Context, cred Credential, r core.Reporter) error

// fakeDriver runs its steps in order, one per Run call, and blocks until
// ctx ends once they are used up.
type fakeDriver struct {
	mu       sync.Mutex
	steps    []step
	creds    []Credential
	ids      []string // the client ID of each Run
	released int
	netchg   int // NetworkChanged calls
}

// NetworkChanged makes a fakeDriver a core.NetworkChanger.
func (d *fakeDriver) NetworkChanged() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.netchg++
}

func (d *fakeDriver) clientIDs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.ids...)
}

func (d *fakeDriver) Release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.released++
}

func (d *fakeDriver) releases() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.released
}

// newFake is New with a fake driver in place of the MASQUE one.
func newFake(d core.Driver, cfg Config) (*Client, error) {
	if cfg.Credential == nil {
		return nil, core.InvalidConfig("connect: Credential is required")
	}
	return newClient(cfg, d), nil
}

func (d *fakeDriver) Run(ctx context.Context, _ Device, cred Credential, clientID string, r core.Reporter) error {
	d.mu.Lock()
	d.creds = append(d.creds, cred)
	d.ids = append(d.ids, clientID)
	var s step
	if len(d.steps) > 0 {
		s, d.steps = d.steps[0], d.steps[1:]
	}
	d.mu.Unlock()
	if s == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return s(ctx, cred, r)
}

func (d *fakeDriver) usedCreds() []Credential {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Credential(nil), d.creds...)
}

// seqSource returns its credentials in order, repeating the last.
type seqSource struct {
	mu    sync.Mutex
	creds []Credential
}

func (s *seqSource) Credential(context.Context) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.creds[0]
	if len(s.creds) > 1 {
		s.creds = s.creds[1:]
	}
	return c, nil
}

var testNetwork = Network{
	Prefix:  netip.MustParsePrefix("fd00:0:1::/96"),
	Address: netip.MustParseAddr("fd00:0:1::1"),
	Routes:  []netip.Prefix{netip.MustParsePrefix("fd20::/32")},
	MTU:     1280,
}

func upAndWait(path Path) step {
	return func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, path)
		<-ctx.Done()
		return ctx.Err()
	}
}

func refused(context.Context, Credential, core.Reporter) error {
	return errors.Join(ErrCredentialRefused, errors.New("provider answered 403"))
}

func newTestClient(t *testing.T, d core.Driver, src CredentialSource) *Client {
	t.Helper()
	c, err := newFake(d, Config{
		Credential: src,
		Backoff:    Backoff{Initial: time.Millisecond, Max: 2 * time.Millisecond},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// run starts c.Run and returns a channel with its result.
func run(ctx context.Context, c *Client) <-chan error {
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, nil) }()
	return done
}

// waitState reads events until one has state want.
func waitState(t *testing.T, c *Client, want State) Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev := <-c.Events():
			if ev.State == want {
				return ev
			}
		case <-timeout:
			t.Fatalf("no %s event", want)
		}
	}
}

func waitDone(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

func TestUpThenCancelReturnsNil(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t1")}})
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)

	ev := waitState(t, c, StateUp)
	if ev.Network.Address != testNetwork.Address || ev.Path.Transport != "h3" {
		t.Errorf("Up event = %+v", ev)
	}
	if got := c.Stats().Path.Transport; got != "h3" {
		t.Errorf("Stats().Path.Transport = %q, want h3", got)
	}
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Errorf("Run = %v, want nil after cancel", err)
	}
}

func TestFallbackPathReportsFallback(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h2", Fallback: true})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t1")}})
	run(t.Context(), c)
	if ev := waitState(t, c, StateFallback); !ev.Path.Fallback {
		t.Errorf("Fallback event = %+v", ev)
	}
}

func TestRefusedCredentialIsRefetchedOnce(t *testing.T) {
	d := &fakeDriver{steps: []step{refused, upAndWait(Path{Transport: "h3"})}}
	src := &seqSource{creds: []Credential{BearerToken("old"), BearerToken("rotated")}}
	c := newTestClient(t, d, src)
	run(t.Context(), c)

	waitState(t, c, StateUp)
	got := d.usedCreds()
	if len(got) != 2 || got[0] != BearerToken("old") || got[1] != BearerToken("rotated") {
		t.Errorf("driver saw %v, want [old rotated]", got)
	}
}

func TestSameCredentialAfterRefusalRevokes(t *testing.T) {
	d := &fakeDriver{steps: []step{refused}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("same")}})
	done := run(context.Background(), c)

	waitState(t, c, StateRevoked)
	if err := waitDone(t, done); !errors.Is(err, ErrRevoked) || !errors.Is(err, ErrCredentialRefused) {
		t.Errorf("Run = %v, want ErrRevoked wrapping ErrCredentialRefused", err)
	}
	if n := len(d.usedCreds()); n != 1 {
		t.Errorf("driver ran %d times, want 1: the refused credential must not be retried", n)
	}
}

func TestFreshCredentialRefusedTooRevokes(t *testing.T) {
	d := &fakeDriver{steps: []step{refused, refused}}
	src := &seqSource{creds: []Credential{BearerToken("a"), BearerToken("b")}}
	c := newTestClient(t, d, src)
	done := run(context.Background(), c)

	if err := waitDone(t, done); !errors.Is(err, ErrRevoked) {
		t.Errorf("Run = %v, want ErrRevoked", err)
	}
	if n := len(d.usedCreds()); n != 2 {
		t.Errorf("driver ran %d times, want 2", n)
	}
}

func TestReplacedStops(t *testing.T) {
	d := &fakeDriver{steps: []step{func(context.Context, Credential, core.Reporter) error {
		return errors.Join(ErrReplaced, errors.New("closed by provider"))
	}}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	done := run(context.Background(), c)

	waitState(t, c, StateReplaced)
	if err := waitDone(t, done); !errors.Is(err, ErrReplaced) {
		t.Errorf("Run = %v, want ErrReplaced", err)
	}
}

func TestTransientFailureReconnects(t *testing.T) {
	drop := func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		return errors.New("tunnel read: connection reset")
	}
	d := &fakeDriver{steps: []step{drop, upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	run(t.Context(), c)

	waitState(t, c, StateUp)
	if ev := waitState(t, c, StateDown); ev.Err == nil {
		t.Error("Down event without an error")
	}
	waitState(t, c, StateUp)
	if got := c.Stats().Reconnects; got != 1 {
		t.Errorf("Reconnects = %d, want 1", got)
	}
}

func TestReporterCountsTraffic(t *testing.T) {
	d := &fakeDriver{steps: []step{func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		r.Sent(100)
		r.Sent(50)
		r.Received(70)
		r.Dropped()
		<-ctx.Done()
		return ctx.Err()
	}}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	waitState(t, c, StateUp)
	cancel()
	waitDone(t, done)

	s := c.Stats()
	if s.PacketsOut != 2 || s.BytesOut != 150 || s.PacketsIn != 1 || s.BytesIn != 70 || s.Dropped != 1 {
		t.Errorf("Stats = %+v", s)
	}
}

func TestCredentialEquality(t *testing.T) {
	if !core.Equal(BearerToken("a"), BearerToken("a")) || core.Equal(BearerToken("a"), BearerToken("b")) {
		t.Error("BearerToken equality")
	}
	if core.Equal(BearerToken("a"), nil) || !core.Equal(nil, nil) {
		t.Error("nil credential equality")
	}
}

func TestRunReleasesDriverOnReturn(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	waitState(t, c, StateUp)
	if n := d.releases(); n != 0 {
		t.Errorf("driver released %d times while Run runs, want 0", n)
	}
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
	if n := d.releases(); n != 1 {
		t.Errorf("driver released %d times after Run returned, want 1", n)
	}
}

func failing(context.Context, Credential, core.Reporter) error {
	return errors.New("dial: connection refused")
}

// failSteps returns n steps that fail before the tunnel comes up.
func failSteps(n int) []step {
	s := make([]step, n)
	for i := range s {
		s[i] = failing
	}
	return s
}

// waitFor polls cond until it holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// drain returns the events buffered now.
func drain(c *Client) []Event {
	var evs []Event
	for {
		select {
		case ev := <-c.Events():
			evs = append(evs, ev)
		default:
			return evs
		}
	}
}

func TestSlowReaderStillGetsUpAfterManyFailures(t *testing.T) {
	d := &fakeDriver{steps: append(failSteps(3*eventBuffer), upAndWait(Path{Transport: "h3"}))}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	run(t.Context(), c)

	// Read nothing until the tunnel is up, overflowing the buffer.
	waitFor(t, "state up", func() bool { return c.State() == StateUp })
	evs := drain(c)
	if len(evs) == 0 || len(evs) > eventBuffer {
		t.Fatalf("got %d buffered events, want 1..%d", len(evs), eventBuffer)
	}
	last := evs[len(evs)-1]
	if last.State != StateUp || last.Network.Address != testNetwork.Address {
		t.Errorf("last event = %+v, want the Up", last)
	}
}

func TestEmitKeepsNewestWhenFull(t *testing.T) {
	c := newTestClient(t, &fakeDriver{}, &seqSource{creds: []Credential{BearerToken("t")}})
	const n = 5 * eventBuffer
	for i := range n {
		c.emit(Event{State: StateDown, Err: fmt.Errorf("attempt %d", i)})
	}
	c.emit(Event{State: StateUp, Network: testNetwork})

	evs := drain(c)
	if len(evs) != eventBuffer {
		t.Fatalf("got %d events, want %d", len(evs), eventBuffer)
	}
	// The newest events survive, in order.
	for i, ev := range evs[:len(evs)-1] {
		want := fmt.Sprintf("attempt %d", n-eventBuffer+1+i)
		if ev.Err == nil || ev.Err.Error() != want {
			t.Errorf("event %d = %v, want %q", i, ev.Err, want)
		}
	}
	if evs[len(evs)-1].State != StateUp {
		t.Errorf("last event = %+v, want Up", evs[len(evs)-1])
	}
}

func TestEmitConcurrentWithReader(t *testing.T) {
	c := newTestClient(t, &fakeDriver{}, &seqSource{creds: []Credential{BearerToken("t")}})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-c.Events():
			case <-stop:
				return
			}
		}
	})
	for range 1000 {
		c.emit(Event{State: StateDown})
	}
	close(stop)
	wg.Wait()
	c.emit(Event{State: StateUp, Network: testNetwork})
	evs := drain(c)
	if len(evs) == 0 || evs[len(evs)-1].State != StateUp {
		t.Errorf("newest event lost: %+v", evs)
	}
}

func TestStateAndNetworkFollowTransitions(t *testing.T) {
	drop := func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		return errors.New("tunnel read: connection reset")
	}
	d := &fakeDriver{steps: []step{drop, upAndWait(Path{Transport: "h2", Fallback: true})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})

	if s := c.State(); s != StateDown {
		t.Errorf("State before Run = %s, want down", s)
	}
	if _, ok := c.Network(); ok {
		t.Error("Network before Run reported a network")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	waitState(t, c, StateUp)
	waitState(t, c, StateDown)
	waitState(t, c, StateFallback)
	if s := c.State(); s != StateFallback {
		t.Errorf("State = %s, want fallback", s)
	}
	nw, ok := c.Network()
	if !ok || nw.Address != testNetwork.Address || nw.MTU != testNetwork.MTU {
		t.Errorf("Network = %+v, %v; want the test network", nw, ok)
	}
	nw.Routes[0] = netip.MustParsePrefix("::/0")
	if again, _ := c.Network(); again.Routes[0] != testNetwork.Routes[0] {
		t.Error("Network returned routes that alias the client's copy")
	}

	cancel()
	if err := waitDone(t, done); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if s := c.State(); s != StateDown {
		t.Errorf("State after Run = %s, want down", s)
	}
	if _, ok := c.Network(); ok {
		t.Error("Network after Run reported a network")
	}
}

// TestEventRoutesAreTheReaders checks that the routes of an up event are a
// copy: changing them changes neither the network the driver reported, which
// it keeps to compare updates with, nor what Network reports.
func TestEventRoutesAreTheReaders(t *testing.T) {
	reported := testNetwork
	reported.Routes = slices.Clone(testNetwork.Routes)
	upped := make(chan struct{})
	release := make(chan struct{})
	d := &fakeDriver{steps: []step{func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(reported, Path{Transport: "h3"})
		close(upped)
		<-release
		// The driver reads its copy again, as the MASQUE driver does when
		// it compares an update with what it reported.
		if !slices.Equal(reported.Routes, testNetwork.Routes) {
			t.Errorf("the driver's routes = %v after the reader changed the event's; want %v", reported.Routes, testNetwork.Routes)
		}
		<-ctx.Done()
		return ctx.Err()
	}}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	defer func() {
		cancel()
		if err := waitDone(t, done); err != nil {
			t.Errorf("Run = %v", err)
		}
	}()

	<-upped
	up := waitState(t, c, StateUp)
	up.Network.Routes[0] = netip.MustParsePrefix("::/0")
	close(release)
	if nw, _ := c.Network(); !slices.Equal(nw.Routes, testNetwork.Routes) {
		t.Errorf("Network routes = %v after the reader changed the event's; want %v", nw.Routes, testNetwork.Routes)
	}
}

func TestTerminalStateSticksAfterRun(t *testing.T) {
	d := &fakeDriver{steps: []step{func(context.Context, Credential, core.Reporter) error { return ErrReplaced }}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	waitDone(t, run(context.Background(), c))
	if s := c.State(); s != StateReplaced {
		t.Errorf("State = %s, want replaced", s)
	}
}

func TestNetworkChangedReconnectsAtOnce(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"}), upAndWait(Path{Transport: "h3"})}}
	c, err := newFake(d, Config{
		Credential: &seqSource{creds: []Credential{BearerToken("t")}},
		// A backoff wait would fail the test's deadline.
		Backoff: Backoff{Initial: time.Hour, Max: time.Hour},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	waitState(t, c, StateUp)

	c.NetworkChanged()
	ev := waitState(t, c, StateDown)
	if !errors.Is(ev.Err, ErrNetworkChanged) {
		t.Errorf("Down error = %v, want ErrNetworkChanged", ev.Err)
	}
	waitState(t, c, StateConnecting)
	waitState(t, c, StateUp)
	if n := len(d.usedCreds()); n != 2 {
		t.Errorf("driver ran %d times, want 2", n)
	}
	if got := c.Stats().Reconnects; got != 1 {
		t.Errorf("Reconnects = %d, want 1", got)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned %v after NetworkChanged", err)
	default:
	}
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
}

func TestNetworkChangedSkipsBackoffWait(t *testing.T) {
	d := &fakeDriver{steps: []step{failing, upAndWait(Path{Transport: "h3"})}}
	c, err := newFake(d, Config{
		Credential: &seqSource{creds: []Credential{BearerToken("t")}},
		Backoff:    Backoff{Initial: time.Hour, Max: time.Hour},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	run(t.Context(), c)
	waitState(t, c, StateDown)
	c.NetworkChanged()
	waitState(t, c, StateUp)
}

func TestNetworkChangedWhileIdleIsHarmless(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	for range 3 {
		c.NetworkChanged() // before Run: no tunnel to end
	}
	run(t.Context(), c)
	waitState(t, c, StateUp)
	time.Sleep(20 * time.Millisecond)
	for _, ev := range drain(c) {
		t.Errorf("unexpected event %+v: a stale NetworkChanged ended the tunnel", ev)
	}
	if n := len(d.usedCreds()); n != 1 {
		t.Errorf("driver ran %d times, want 1", n)
	}
}

func TestNetworkChangedConcurrentCalls(t *testing.T) {
	c := newTestClient(t, &fakeDriver{}, &seqSource{creds: []Credential{BearerToken("t")}})
	run(t.Context(), c)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				c.NetworkChanged()
				_ = c.State()
				_, _ = c.Network()
			}
		})
	}
	wg.Wait()
}

func TestNilCredentialIsASourceError(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	src := &seqSource{creds: []Credential{nil, BearerToken("t")}}
	c := newTestClient(t, d, src)
	run(t.Context(), c)

	if ev := waitState(t, c, StateDown); ev.Err == nil {
		t.Error("Down event without an error")
	}
	waitState(t, c, StateUp)
	if got := d.usedCreds(); len(got) != 1 || got[0] != BearerToken("t") {
		t.Errorf("driver saw %v, want [t]", got)
	}
}

func TestNilCredentialOnRefetchIsASourceError(t *testing.T) {
	d := &fakeDriver{steps: []step{refused, upAndWait(Path{Transport: "h3"})}}
	src := &seqSource{creds: []Credential{BearerToken("a"), nil, BearerToken("b")}}
	c := newTestClient(t, d, src)
	run(t.Context(), c)

	waitState(t, c, StateDown)
	waitState(t, c, StateUp)
	if got := d.usedCreds(); len(got) != 2 || got[0] != BearerToken("a") || got[1] != BearerToken("b") {
		t.Errorf("driver saw %v, want [a b]", got)
	}
}

// errSource fails n times, then returns a token.
type errSource struct {
	mu sync.Mutex
	n  int
}

var errKeychainLocked = errors.New("keychain locked")

func (s *errSource) Credential(context.Context) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n > 0 {
		s.n--
		return nil, errKeychainLocked
	}
	return BearerToken("t"), nil
}

func TestCredentialSourceErrorRetries(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &errSource{n: 2})
	run(t.Context(), c)

	for range 2 {
		if ev := waitState(t, c, StateDown); !errors.Is(ev.Err, errKeychainLocked) {
			t.Errorf("Down error = %v, want the source's error", ev.Err)
		}
	}
	waitState(t, c, StateUp)
	if n := len(d.usedCreds()); n != 1 {
		t.Errorf("driver ran %d times, want 1", n)
	}
}

func TestCancelDuringBackoffReturnsPromptly(t *testing.T) {
	d := &fakeDriver{steps: []step{failing}}
	c, err := newFake(d, Config{
		Credential: &seqSource{creds: []Credential{BearerToken("t")}},
		Backoff:    Backoff{Initial: time.Hour, Max: time.Hour},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	waitState(t, c, StateDown)
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
}

// blockingSource blocks until ctx ends, as a keychain prompt might.
type blockingSource struct{ called chan struct{} }

func (s blockingSource) Credential(ctx context.Context) (Credential, error) {
	close(s.called)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCancelDuringCredentialFetchReturnsNil(t *testing.T) {
	src := blockingSource{called: make(chan struct{})}
	c := newTestClient(t, &fakeDriver{}, src)
	ctx, cancel := context.WithCancel(context.Background())
	done := run(ctx, c)
	<-src.called
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
	for _, ev := range drain(c) {
		if ev.State == StateDown {
			t.Errorf("cancel reported as %+v", ev)
		}
	}
}

// retryLog records the retry_in of every "tunnel down" log.
type retryLog struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (h *retryLog) Enabled(context.Context, slog.Level) bool { return true }
func (h *retryLog) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *retryLog) WithGroup(string) slog.Handler            { return h }
func (h *retryLog) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "retry_in" {
			h.mu.Lock()
			h.waits = append(h.waits, a.Value.Duration())
			h.mu.Unlock()
		}
		return true
	})
	return nil
}

func (h *retryLog) get() []time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]time.Duration(nil), h.waits...)
}

// backoffAfterSession fails three times, runs session, then fails once
// more, and returns the backoff waits the Client logged.
func backoffAfterSession(t *testing.T, stable time.Duration, session step) []time.Duration {
	t.Helper()
	old := stableAfter
	stableAfter = stable
	t.Cleanup(func() { stableAfter = old })

	steps := append(failSteps(3), session, failing, upAndWait(Path{Transport: "h3"}))
	h := &retryLog{}
	c, err := newFake(&fakeDriver{steps: steps}, Config{
		Credential: &seqSource{creds: []Credential{BearerToken("t")}},
		Backoff:    Backoff{Initial: time.Millisecond, Max: time.Second},
		Logger:     slog.New(h),
	})
	if err != nil {
		t.Fatal(err)
	}
	run(t.Context(), c)
	waitFor(t, "five backoff waits", func() bool { return len(h.get()) >= 5 })
	return h.get()[:5]
}

func TestBackoffResetsAfterStableSession(t *testing.T) {
	session := func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		time.Sleep(30 * time.Millisecond)
		return errors.New("tunnel read: connection reset")
	}
	got := backoffAfterSession(t, 10*time.Millisecond, session)
	// 1, 2, 4 ms before the session; it was stable, so 1 ms after it.
	want := []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond, time.Millisecond, 2 * time.Millisecond}
	if !slices.Equal(got, want) {
		t.Errorf("waits = %v, want %v", got, want)
	}
}

func TestBackoffKeepsGrowingAfterShortSession(t *testing.T) {
	session := func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		return errors.New("tunnel read: connection reset")
	}
	got := backoffAfterSession(t, time.Hour, session)
	want := []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 16 * time.Millisecond}
	if !slices.Equal(got, want) {
		t.Errorf("waits = %v, want %v", got, want)
	}
}

func TestStableWindowStartsAtFirstUp(t *testing.T) {
	// The session comes up, stays up past the window, then reports Up
	// again (as a move back to HTTP/3 does) just before it ends. Measured
	// from the last Up it would look short.
	session := func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h2", Fallback: true})
		time.Sleep(30 * time.Millisecond)
		r.Up(testNetwork, Path{Transport: "h3"})
		return errors.New("tunnel read: connection reset")
	}
	got := backoffAfterSession(t, 10*time.Millisecond, session)
	if got[3] != time.Millisecond {
		t.Errorf("wait after the session = %v, want the backoff reset to 1ms (waits %v)", got[3], got)
	}
}

func TestReporterAfterRunReturns(t *testing.T) {
	leaked := make(chan core.Reporter, 1)
	d := &fakeDriver{steps: []step{func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		leaked <- r
		return ErrReplaced
	}}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	waitDone(t, run(context.Background(), c))

	r := <-leaked
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			r.Sent(10)
			r.Received(20)
			r.Dropped()
			r.Up(testNetwork, Path{Transport: "late"})
			r.Logger().Debug("late")
		})
	}
	wg.Wait()
	if s := c.State(); s != StateReplaced {
		t.Errorf("State = %s after a late Up, want replaced", s)
	}
	if s := c.Stats(); s.PacketsOut != 4 || s.BytesIn != 80 || s.Dropped != 4 || s.Path.Transport != "h3" {
		t.Errorf("Stats = %+v", s)
	}
}

// TestReconnectsCountTunnelsThatCameUp covers the reconnect half of
// CORE-25: a tunnel that came up and went down counts as a reconnect, and
// an attempt that failed before coming up doesn't.
func TestReconnectsCountTunnelsThatCameUp(t *testing.T) {
	failBeforeUp := func(context.Context, Credential, core.Reporter) error {
		return errors.New("dial: connection refused")
	}
	dropAfterUp := func(_ context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h3"})
		return errors.New("tunnel read: connection reset")
	}
	d := &fakeDriver{steps: []step{failBeforeUp, failBeforeUp, dropAfterUp, upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	run(t.Context(), c)

	waitState(t, c, StateUp)
	waitState(t, c, StateDown)
	waitState(t, c, StateUp)
	if got := c.Stats().Reconnects; got != 1 {
		t.Errorf("Reconnects = %d, want 1: only the tunnel that came up counts", got)
	}
}
