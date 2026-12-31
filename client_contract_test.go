// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/core"
)

// endsWith is a step that comes up and then has the provider end the session
// with a SESSION_END reason.
func endsWith(reason uint64, afterUp bool) step {
	return func(_ context.Context, _ Credential, r core.Reporter) error {
		if afterUp {
			r.Up(testNetwork, Path{Transport: "h3"})
		}
		return &core.SessionEndedError{Reason: reason}
	}
}

// slowClient is a client whose backoff is wait, for telling a reconnect at
// once from one after the backoff.
func slowClient(t *testing.T, d core.Driver, src CredentialSource, wait time.Duration) *Client {
	t.Helper()
	c, err := newFake(d, Config{
		Credential: src,
		Backoff:    Backoff{Initial: wait, Max: wait},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSessionEndReason2 covers SESSION-02: a session the provider ended
// because its credential was retired reports down with CredentialRefused and
// fetches the credential again. After up, a different credential reconnects
// at once; the same credential, or a session that never reached up, waits
// out the backoff.
func TestSessionEndReason2(t *testing.T) {
	const backoff = 400 * time.Millisecond
	tests := []struct {
		name    string
		afterUp bool
		creds   []Credential
		atOnce  bool
	}{
		{"up, a different credential", true, []Credential{BearerToken("old"), BearerToken("new")}, true},
		{"up, the same credential", true, []Credential{BearerToken("same")}, false},
		{"never up, a different credential", false, []Credential{BearerToken("old"), BearerToken("new")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDriver{steps: []step{endsWith(core.EndCredential, tt.afterUp), upAndWait(Path{Transport: "h3"})}}
			c := slowClient(t, d, &seqSource{creds: tt.creds}, backoff)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			run(ctx, c)

			if tt.afterUp {
				waitState(t, c, StateUp)
			}
			down := waitState(t, c, StateDown)
			downAt := time.Now()
			if !errors.Is(down.Err, ErrCredentialRefused) {
				t.Errorf("down error = %v, want CredentialRefused", down.Err)
			}
			waitState(t, c, StateUp)
			waited := time.Since(downAt)
			if tt.atOnce && waited > backoff/2 {
				t.Errorf("reconnected after %v, want at once rather than after the %v backoff", waited, backoff)
			}
			if !tt.atOnce && waited < backoff*3/4 {
				t.Errorf("reconnected after %v, want it to wait out the %v backoff", waited, backoff)
			}
			creds := d.usedCreds()
			if len(creds) != 2 {
				t.Fatalf("driver saw %v, want two attempts", creds)
			}
			// The credential was fetched again, so the second attempt used
			// the source's next one.
			if want := tt.creds[len(tt.creds)-1]; creds[1] != want {
				t.Errorf("second attempt used %v, want %v", creds[1], want)
			}
			if tt.afterUp {
				if got := c.Stats().Reconnects; got != 1 {
					t.Errorf("Reconnects = %d, want 1", got)
				}
			}
		})
	}
}

// TestCredentialRefusedAfterUpReconnectsAfterTheBackoff covers the client's
// half of SESSION-12 and MASQUE-10: a driver whose move was refused the
// credential after the old session ended reports down with CredentialRefused,
// and the client reconnects after the backoff with the credential the source
// then returns.
func TestCredentialRefusedAfterUpReconnectsAfterTheBackoff(t *testing.T) {
	const backoff = 400 * time.Millisecond
	refusedAfterUp := func(_ context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h2", Fallback: true})
		return errors.Join(ErrCredentialRefused, errors.New("moving back to HTTP/3: provider answered 401"))
	}
	d := &fakeDriver{steps: []step{refusedAfterUp, upAndWait(Path{Transport: "h3"})}}
	c := slowClient(t, d, &seqSource{creds: []Credential{BearerToken("old"), BearerToken("new")}}, backoff)
	run(t.Context(), c)

	waitState(t, c, StateFallback)
	down := waitState(t, c, StateDown)
	downAt := time.Now()
	if !errors.Is(down.Err, ErrCredentialRefused) {
		t.Errorf("down error = %v, want CredentialRefused", down.Err)
	}
	waitState(t, c, StateUp)
	if waited := time.Since(downAt); waited < backoff*3/4 {
		t.Errorf("reconnected after %v, want it to wait out the %v backoff", waited, backoff)
	}
	if got := d.usedCreds(); len(got) != 2 || got[1] != BearerToken("new") {
		t.Errorf("driver saw %v, want the second attempt to use the source's next credential", got)
	}
}

// A session ended because its credential was retired, whose new credential is
// refused too, is under the refusal rules again: the same credential after a
// refusal revokes.
func TestSessionEndReason2ThenRefusalFollowsTheRefusalRules(t *testing.T) {
	d := &fakeDriver{steps: []step{endsWith(core.EndCredential, true), refused, refused}}
	src := &seqSource{creds: []Credential{BearerToken("a"), BearerToken("b"), BearerToken("b")}}
	c := newTestClient(t, d, src)
	done := run(context.Background(), c)
	waitState(t, c, StateRevoked)
	if err := waitDone(t, done); !errors.Is(err, ErrRevoked) {
		t.Errorf("Run = %v, want ErrRevoked", err)
	}
}

// Other reasons reconnect with backoff, and reason 1 stops the run: the
// client's side of SESSION-01, SESSION-03 and SESSION-09.
func TestSessionEndReasons(t *testing.T) {
	for _, reason := range []uint64{core.EndNoReason, core.EndNewerSession, 42} {
		d := &fakeDriver{steps: []step{endsWith(reason, true), upAndWait(Path{Transport: "h3"})}}
		c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
		run(t.Context(), c)
		waitState(t, c, StateUp)
		down := waitState(t, c, StateDown)
		if errors.Is(down.Err, ErrCredentialRefused) || errors.Is(down.Err, ErrReplaced) {
			t.Errorf("reason %d: down error = %v", reason, down.Err)
		}
		waitState(t, c, StateUp)
		if n := len(d.usedCreds()); n != 2 {
			t.Errorf("reason %d: %d attempts, want 2", reason, n)
		}
	}

	d := &fakeDriver{steps: []step{endsWith(core.EndReplaced, true)}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	done := run(context.Background(), c)
	ev := waitState(t, c, StateReplaced)
	if !errors.Is(ev.Err, ErrReplaced) {
		t.Errorf("replaced event error = %v", ev.Err)
	}
	if err := waitDone(t, done); !errors.Is(err, ErrReplaced) {
		t.Errorf("Run = %v, want ErrReplaced", err)
	}
	if c.State() != StateReplaced {
		t.Errorf("state after Run = %s, want the terminal replaced", c.State())
	}
	if n := len(d.usedCreds()); n != 1 {
		t.Errorf("driver ran %d times; a replaced client must not reconnect", n)
	}
}

// A provider that refuses the contract version ends the run in the terminal
// incompatible state, carrying the versions it supports.
func TestIncompatibleContractIsTerminal(t *testing.T) {
	supported := []string{"0.4", "1.0"}
	refusal := func(context.Context, Credential, core.Reporter) error {
		return &IncompatibleContractError{Version: ContractVersion, Supported: supported}
	}
	d := &fakeDriver{steps: []step{refusal, upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	done := run(context.Background(), c)

	ev := waitState(t, c, StateIncompatible)
	ie, ok := errors.AsType[*IncompatibleContractError](ev.Err)
	if !ok || !slices.Equal(ie.Supported, supported) {
		t.Fatalf("incompatible event error = %v, want the supported versions", ev.Err)
	}
	if err := waitDone(t, done); !errors.Is(err, ErrIncompatibleContract) {
		t.Errorf("Run = %v, want ErrIncompatibleContract", err)
	}
	if c.State() != StateIncompatible {
		t.Errorf("state after Run = %s, want it to stay incompatible", c.State())
	}
	if n := len(d.usedCreds()); n != 1 {
		t.Errorf("driver ran %d times, want 1: no retry, no credential refetch", n)
	}
}

// NoAssignment and ProviderStatus are retried with backoff.
func TestNoAssignmentAndProviderStatusAreRetried(t *testing.T) {
	for _, kind := range []error{ErrNoAssignment, ErrProviderStatus} {
		failing := func(context.Context, Credential, core.Reporter) error { return kind }
		d := &fakeDriver{steps: []step{failing, upAndWait(Path{Transport: "h3"})}}
		c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
		run(t.Context(), c)
		if down := waitState(t, c, StateDown); !errors.Is(down.Err, kind) {
			t.Errorf("down error = %v, want %v", down.Err, kind)
		}
		waitState(t, c, StateUp)
	}
}

// Every Run of a client gets the client's galactic-client-id: 16 random
// bytes in unpadded base64url, and another client gets another one.
func TestClientIDIsTheSameForEveryRun(t *testing.T) {
	fail := func(context.Context, Credential, core.Reporter) error { return errors.New("down") }
	d := &fakeDriver{steps: []step{fail, fail, upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	run(t.Context(), c)
	waitState(t, c, StateUp)

	ids := d.clientIDs()
	if len(ids) != 3 || ids[0] == "" || ids[0] != ids[1] || ids[1] != ids[2] {
		t.Fatalf("client IDs %v, want one ID for every run", ids)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(ids[0]); err != nil || len(raw) != 16 || len(ids[0]) != 22 {
		t.Errorf("client ID %q isn't 16 random bytes in unpadded base64url", ids[0])
	}
	other := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	oc := newTestClient(t, other, &seqSource{creds: []Credential{BearerToken("t")}})
	run(t.Context(), oc)
	waitState(t, oc, StateUp)
	if got := other.clientIDs(); len(got) != 1 || got[0] == ids[0] {
		t.Errorf("a new client's ID %v repeats %q", got, ids[0])
	}
}

// A driver that keeps state across runs hears of a network change when the
// client acts on it, whether it ended a tunnel or cut a backoff wait short.
func TestNetworkChangeReachesTheDriver(t *testing.T) {
	t.Run("a running tunnel", func(t *testing.T) {
		d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"}), upAndWait(Path{Transport: "h3"})}}
		c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
		run(t.Context(), c)
		waitState(t, c, StateUp)
		c.NetworkChanged()
		waitState(t, c, StateDown)
		waitState(t, c, StateUp)
		if d.netchg != 1 {
			t.Errorf("the driver heard of %d network changes, want 1", d.netchg)
		}
	})
	t.Run("a backoff wait", func(t *testing.T) {
		fail := func(context.Context, Credential, core.Reporter) error { return errors.New("down") }
		d := &fakeDriver{steps: []step{fail, upAndWait(Path{Transport: "h3"})}}
		c := slowClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}}, time.Hour)
		run(t.Context(), c)
		waitState(t, c, StateDown)
		c.NetworkChanged()
		waitState(t, c, StateUp)
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.netchg != 1 {
			t.Errorf("the driver heard of %d network changes, want 1", d.netchg)
		}
	})
}
