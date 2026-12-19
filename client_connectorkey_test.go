// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/core"
	"go.datum.net/connect-go/masque"
)

// fakeKey is a KeySource that returns a new token for every call and
// records the audience of each.
type fakeKey struct {
	vpc         string
	propagation time.Duration

	mu        sync.Mutex
	audiences []string
	n         int
}

func (k *fakeKey) Credential(context.Context) (Credential, error) {
	return nil, errors.New("fakeKey: no audience")
}

func (k *fakeKey) CredentialFor(_ context.Context, audience string) (Credential, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.audiences = append(k.audiences, audience)
	k.n++
	return BearerToken(fmt.Sprintf("dck1.token-%d", k.n)), nil
}

func (k *fakeKey) VPC() string                { return k.vpc }
func (k *fakeKey) Propagation() time.Duration { return k.propagation }

func (k *fakeKey) audiencesSeen() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.audiences...)
}

var _ KeySource = (*fakeKey)(nil)

// keyRefusal is a step the provider refuses with status, recording when the
// attempt ran.
func keyRefusal(status int, at *timeline) step {
	return func(context.Context, Credential, core.Reporter) error {
		at.add()
		return fmt.Errorf("%w: %w", ErrCredentialRefused, &masque.StatusError{HTTP: masque.HTTPH3, Code: status})
	}
}

// keyRefusals returns n steps refused with status.
func keyRefusals(n, status int, at *timeline) []step {
	s := make([]step, n)
	for i := range s {
		s[i] = keyRefusal(status, at)
	}
	return s
}

// timeline records when each attempt ran.
type timeline struct {
	mu    sync.Mutex
	times []time.Time
}

func (tl *timeline) add() {
	tl.mu.Lock()
	tl.times = append(tl.times, time.Now())
	tl.mu.Unlock()
}

func (tl *timeline) get() []time.Time {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	return append([]time.Time(nil), tl.times...)
}

// newKeyClient is a test client for a fakeKey, with the key's retry waits
// scaled to initial, doubling up to 8 times initial as the contract's 1 to 8
// seconds do.
func newKeyClient(t *testing.T, d core.Driver, k *fakeKey, initial time.Duration) *Client {
	t.Helper()
	c := newTestClient(t, d, k)
	c.keyRetryInitial, c.keyRetryMax = initial, 8*initial
	return c
}

// TestNewChecksConnectorKey covers the client's part of CRED-08: New fails
// with ErrInvalidConfig for an IP-address authority, a VPC other than the
// key's, or a propagation that is not positive.
func TestNewChecksConnectorKey(t *testing.T) {
	const vpc = "tenant/vpc"
	key := &fakeKey{vpc: vpc, propagation: 30 * time.Second}
	for name, tc := range map[string]struct {
		authority, vpc string
		key            *fakeKey
	}{
		"IPv4 authority":          {"192.0.2.10", vpc, key},
		"IPv4 authority and port": {"192.0.2.10:8443", vpc, key},
		"IPv6 authority":          {"[2001:db8::10]", vpc, key},
		"IPv6 authority and port": {"[2001:db8::10]:443", vpc, key},
		"another VPC":             {"gateway.example.com", "tenant/other", key},
		"zero propagation":        {"gateway.example.com", vpc, &fakeKey{vpc: vpc}},
		"negative propagation":    {"gateway.example.com", vpc, &fakeKey{vpc: vpc, propagation: -time.Second}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(Config{MASQUE: masque.Config{Authority: tc.authority, VPC: tc.vpc}, Credential: tc.key})
			if !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("New = %v, want an error wrapping ErrInvalidConfig", err)
			}
		})
	}
	for _, authority := range []string{"gateway.example.com", "gateway.example.com:8443"} {
		if _, err := New(Config{MASQUE: masque.Config{Authority: authority, VPC: vpc}, Credential: key}); err != nil {
			t.Errorf("New with authority %q = %v", authority, err)
		}
	}
	// The IP-address rule is the key's: other sources may dial an address.
	if _, err := New(Config{MASQUE: masque.Config{Authority: "192.0.2.10", VPC: vpc}, Credential: &seqSource{creds: []Credential{BearerToken("t")}}}); err != nil {
		t.Errorf("New with a bearer token and an IP authority = %v", err)
	}
}

// TestAudienceSourceGetsTheAuthorityHost covers CRED-07's audience clause
// for the client: every credential, for an attempt, a refetch after a
// refusal, and a move back to HTTP/3 through the reporter, is asked for the
// host of the authority, lowercase and without a port, even when the
// endpoint and server name differ.
func TestAudienceSourceGetsTheAuthorityHost(t *testing.T) {
	fetched := make(chan error, 1)
	at := &timeline{}
	d := &fakeDriver{steps: []step{
		keyRefusal(http.StatusUnauthorized, at),
		func(ctx context.Context, _ Credential, r core.Reporter) error {
			r.Up(testNetwork, Path{Transport: "h2", Fallback: true})
			_, err := r.(core.CredentialFetcher).Credential(ctx)
			fetched <- err
			<-ctx.Done()
			return ctx.Err()
		},
	}}
	k := &fakeKey{vpc: "tenant/vpc", propagation: time.Minute}
	c := newKeyClient(t, d, k, time.Millisecond)
	c.cfg.MASQUE = masque.Config{
		Authority:  "Gateway.Example.COM:8443",
		Endpoint:   "192.0.2.10:443",
		ServerName: "other.example.net",
		VPC:        "tenant/vpc",
	}
	c.audience = authorityHost(c.cfg.MASQUE.Authority)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := run(ctx, c)
	if err := <-fetched; err != nil {
		t.Fatalf("reporter's Credential = %v", err)
	}
	cancel()
	waitDone(t, done)

	got := k.audiencesSeen()
	if len(got) != 3 {
		t.Fatalf("source asked %d times (%v), want 3: the attempt, the retry and the move", len(got), got)
	}
	for _, aud := range got {
		if aud != "gateway.example.com" {
			t.Errorf("audiences %v, want gateway.example.com each time", got)
			break
		}
	}
	if used := d.usedCreds(); len(used) != 2 || core.Equal(used[0], used[1]) {
		t.Errorf("attempts used %v, want two different tokens", used)
	}
}

// TestAudienceSourceNewClient checks that New takes the audience from the
// authority.
func TestAudienceSourceNewClient(t *testing.T) {
	for authority, want := range map[string]string{
		"gateway.example.com":      "gateway.example.com",
		"Gateway.Example.com:8443": "gateway.example.com",
	} {
		c, err := New(Config{
			MASQUE:     masque.Config{Authority: authority, Endpoint: "192.0.2.10:443", VPC: "tenant/vpc"},
			Credential: &fakeKey{vpc: "tenant/vpc", propagation: time.Second},
		})
		if err != nil {
			t.Fatal(err)
		}
		if c.audience != want {
			t.Errorf("authority %q: audience %q, want %q", authority, c.audience, want)
		}
	}
}

// TestConnectorKey401RetriedUntilUp covers CRED-09: each 401 reports down
// with CredentialRefused and is retried with a new token after waits that
// double from the first, 1, 2, 4 and 8 seconds scaled down here, until the
// provider admits the key.
func TestConnectorKey401RetriedUntilUp(t *testing.T) {
	const unit = 50 * time.Millisecond
	at := &timeline{}
	steps := keyRefusals(5, http.StatusUnauthorized, at)
	steps = append(steps, func(ctx context.Context, cred Credential, r core.Reporter) error {
		at.add()
		return upAndWait(Path{Transport: "h3"})(ctx, cred, r)
	})
	d := &fakeDriver{steps: steps}
	c := newKeyClient(t, d, &fakeKey{vpc: "tenant/vpc", propagation: time.Minute}, unit)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := run(ctx, c)

	downs := 0
	for {
		ev := waitState(t, c, StateDown)
		if !errors.Is(ev.Err, ErrCredentialRefused) {
			t.Fatalf("down event error = %v, want CredentialRefused", ev.Err)
		}
		if downs++; downs == 5 {
			break
		}
	}
	waitState(t, c, StateUp)
	cancel()
	waitDone(t, done)

	times := at.get()
	if len(times) != 6 {
		t.Fatalf("%d attempts, want 6", len(times))
	}
	for i, want := range []time.Duration{unit, 2 * unit, 4 * unit, 8 * unit, 8 * unit} {
		// A timer never fires early; the slack, under the unit, allows a
		// busy machine.
		if got := times[i+1].Sub(times[i]); got < want || got > want+unit-time.Millisecond {
			t.Errorf("wait %d = %v, want about %v", i+1, got, want)
		}
	}
	used := d.usedCreds()
	for i := 1; i < len(used); i++ {
		if core.Equal(used[i], used[i-1]) {
			t.Errorf("attempts %d and %d used the same token", i-1, i)
		}
	}
}

// TestConnectorKeyRetrySchedule covers CRED-09's waits and CRED-10's
// default deadline: with the contract's own values the client tries about
// 1, 3, 7, 15, 23 and 30 seconds after the first 401, then revokes.
func TestConnectorKeyRetrySchedule(t *testing.T) {
	for _, tc := range []struct {
		propagation time.Duration
		want        []time.Duration
	}{
		{30 * time.Second, []time.Duration{1, 3, 7, 15, 23, 30}},
		{10 * time.Second, []time.Duration{1, 3, 7, 10}},
		{500 * time.Millisecond, []time.Duration{0}},
	} {
		var k keyRetryState
		start := time.Unix(1798761600, 0)
		now := start
		var got []time.Duration
		for {
			d, ok := k.next(now, tc.propagation, keyRetryInitial, keyRetryMax)
			if !ok {
				break
			}
			now = now.Add(d)
			got = append(got, now.Sub(start))
			if len(got) > 20 {
				t.Fatal("no deadline")
			}
		}
		if len(tc.want) == 1 && tc.want[0] == 0 {
			if len(got) != 1 || got[0] != tc.propagation {
				t.Errorf("propagation %v: attempts at %v, want one at the deadline", tc.propagation, got)
			}
			continue
		}
		if len(got) != len(tc.want) {
			t.Fatalf("propagation %v: attempts at %v, want %v seconds", tc.propagation, got, tc.want)
		}
		for i, w := range tc.want {
			if got[i] != w*time.Second {
				t.Errorf("propagation %v: attempts at %v, want %v seconds", tc.propagation, got, tc.want)
				break
			}
		}
	}
}

// TestConnectorKey401RevokedAtTheDeadline covers CRED-10 for a configured
// deadline: a key still refused with 401 is tried once at the deadline,
// then the client reports revoked and ends the run with Revoked.
func TestConnectorKey401RevokedAtTheDeadline(t *testing.T) {
	const (
		unit        = 25 * time.Millisecond
		propagation = 250 * time.Millisecond
	)
	at := &timeline{}
	d := &fakeDriver{steps: keyRefusals(20, http.StatusUnauthorized, at)}
	c := newKeyClient(t, d, &fakeKey{vpc: "tenant/vpc", propagation: propagation}, unit)
	done := run(t.Context(), c)

	ev := waitState(t, c, StateRevoked)
	if !errors.Is(ev.Err, ErrRevoked) || !errors.Is(ev.Err, ErrCredentialRefused) {
		t.Errorf("revoked event error = %v, want Revoked wrapping CredentialRefused", ev.Err)
	}
	if err := waitDone(t, done); !errors.Is(err, ErrRevoked) {
		t.Errorf("Run = %v, want ErrRevoked", err)
	}
	// Attempts at 0, 25, 75, 175 and, cut short, 250 ms.
	times := at.get()
	if len(times) != 5 {
		t.Fatalf("%d attempts, want 5", len(times))
	}
	if last := times[4].Sub(times[0]); last < propagation || last > propagation+3*unit {
		t.Errorf("last attempt %v after the first, want at the %v deadline", last, propagation)
	}
}

// TestConnectorKey403Revokes covers CRED-11: a 403, on the attempt's session
// or on a move's new session after the tunnel came up, reports revoked and
// ends the run with Revoked without another attempt.
func TestConnectorKey403Revokes(t *testing.T) {
	forbidden := fmt.Errorf("%w: %w", ErrCredentialRefused, &masque.StatusError{HTTP: masque.HTTPH3, Code: http.StatusForbidden})
	for name, first := range map[string]step{
		"attempt": func(context.Context, Credential, core.Reporter) error { return forbidden },
		"move": func(_ context.Context, _ Credential, r core.Reporter) error {
			r.Up(testNetwork, Path{Transport: "h2", Fallback: true})
			return forbidden
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := &fakeDriver{steps: []step{first, upAndWait(Path{Transport: "h3"})}}
			c := newKeyClient(t, d, &fakeKey{vpc: "tenant/vpc", propagation: time.Minute}, time.Millisecond)
			done := run(t.Context(), c)
			waitState(t, c, StateRevoked)
			if err := waitDone(t, done); !errors.Is(err, ErrRevoked) {
				t.Errorf("Run = %v, want ErrRevoked", err)
			}
			if n := len(d.usedCreds()); n != 1 {
				t.Errorf("%d attempts, want 1", n)
			}
		})
	}
}

// TestRefusalPolicy checks what the reporter tells a driver whose move was
// refused: only a KeySource's 403 is final.
func TestRefusalPolicy(t *testing.T) {
	key := &reporter{c: newTestClient(t, &fakeDriver{}, &fakeKey{vpc: "tenant/vpc", propagation: time.Second})}
	bearer := &reporter{c: newTestClient(t, &fakeDriver{}, &seqSource{creds: []Credential{BearerToken("t")}})}
	for _, tc := range []struct {
		r      *reporter
		status int
		want   bool
	}{
		{key, http.StatusForbidden, true},
		{key, http.StatusUnauthorized, false},
		{bearer, http.StatusForbidden, false},
		{bearer, http.StatusUnauthorized, false},
	} {
		if got := tc.r.FinalRefusal(tc.status); got != tc.want {
			t.Errorf("FinalRefusal(%d) with key %v = %v, want %v", tc.status, tc.r.c.key != nil, got, tc.want)
		}
	}
}

// TestConnectorKeyNetworkChangeKeepsTheDeadline covers CRED-12: a network
// change during a retry wait reconnects at once, and the deadline stays
// where the first 401 put it.
func TestConnectorKeyNetworkChangeKeepsTheDeadline(t *testing.T) {
	const propagation = 600 * time.Millisecond
	at := &timeline{}
	d := &fakeDriver{steps: keyRefusals(20, http.StatusUnauthorized, at)}
	// A first wait far beyond the deadline: only the network change, then
	// the deadline, end a wait.
	c := newKeyClient(t, d, &fakeKey{vpc: "tenant/vpc", propagation: propagation}, time.Hour)
	done := run(t.Context(), c)

	waitState(t, c, StateDown)
	time.Sleep(300 * time.Millisecond)
	changed := time.Now()
	c.NetworkChanged()
	if err := waitDone(t, done); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Run = %v, want ErrRevoked", err)
	}

	times := at.get()
	if len(times) != 3 {
		t.Fatalf("%d attempts, want 3: the first, at the network change, at the deadline", len(times))
	}
	if got := times[1].Sub(changed); got > 100*time.Millisecond {
		t.Errorf("reconnected %v after the network change, want at once", got)
	}
	if got := times[2].Sub(times[0]); got < propagation || got > propagation+200*time.Millisecond {
		t.Errorf("last attempt %v after the first 401, want at the %v deadline", got, propagation)
	}
}

// TestConnectorKeyUpClosesTheDeadline covers CRED-13: once a tunnel comes
// up, a 401 after a later reconnect gets a full propagation again.
func TestConnectorKeyUpClosesTheDeadline(t *testing.T) {
	const propagation = 300 * time.Millisecond
	at := &timeline{}
	upFor := 2 * propagation
	steps := []step{
		keyRefusal(http.StatusUnauthorized, at),
		func(ctx context.Context, _ Credential, r core.Reporter) error {
			r.Up(testNetwork, Path{Transport: "h3"})
			select {
			case <-time.After(upFor):
			case <-ctx.Done():
			}
			return errors.New("tunnel read: connection reset")
		},
	}
	steps = append(steps, keyRefusals(30, http.StatusUnauthorized, at)...)
	d := &fakeDriver{steps: steps}
	c := newKeyClient(t, d, &fakeKey{vpc: "tenant/vpc", propagation: propagation}, 10*time.Millisecond)
	done := run(t.Context(), c)
	if err := waitDone(t, done); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Run = %v, want ErrRevoked", err)
	}

	times := at.get()
	if len(times) < 3 {
		t.Fatalf("%d refused attempts, want at least 3", len(times))
	}
	// times[1] is the first 401 after the tunnel was up, well past the
	// first deadline; the last attempt is a full propagation after it.
	if got := times[len(times)-1].Sub(times[1]); got < propagation {
		t.Errorf("revoked %v after the first 401 that followed the tunnel, want a full %v", got, propagation)
	}
}
