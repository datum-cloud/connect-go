// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// The tests in this file run the driver against fake sessions to check the
// contract's rules for moves: what a session's end means while a tunnel on
// HTTP/2 moves back to HTTP/3, and what a refusal of the new session means.

func sessionEnded(reason uint64) error { return &connect.SessionEndedError{Reason: reason} }

// moveStep returns the script step that dials the move's new session: it
// runs before the move completes, and returns the session or error its
// result gives, after a short pause so the old session's end arrives first.
type moveSteps struct {
	h2  *fakeSession
	s   *script
	d   *driver
	dev *fakeDevice
	rec *recorder
}

// startMove runs a driver whose tunnel falls back to HTTP/2 and then tries
// to move back, with step answering the move's dial. The driver is up on
// HTTP/2 when it returns.
func startMove(t *testing.T, handoff time.Duration, step func(m *moveSteps) func(HTTP) (Session, error)) (*moveSteps, <-chan error) {
	t.Helper()
	m := &moveSteps{h2: newFakeSession(HTTPH2), dev: newFakeDevice(), rec: newRecorder()}
	m.s = &script{}
	m.s.steps = []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked), // the first HTTP/3 attempt
		returns(m.h2, nil),          // the fallback
		step(m),                     // the move back
	}
	m.d = newTestDriver(t, Config{H3Retry: 5 * time.Millisecond}, m.s)
	m.d.handoff = handoff
	done := runDriver(t.Context(), m.d, m.dev, m.rec)
	if p := m.rec.waitUp(t); p.Transport != "h2" || !p.Fallback {
		t.Fatalf("first Up = %+v, want h2 fallback", p)
	}
	return m, done
}

func stillRunning(t *testing.T, done <-chan error, d time.Duration) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("Run returned %v; the tunnel should still be up", err)
	case <-time.After(d):
	}
}

// TestReason1EndsTheRunOnEitherSessionOfAMove covers SESSION-01's move
// clause: reason 1 ends the run as replaced whichever session carries it.
func TestReason1EndsTheRunOnEitherSessionOfAMove(t *testing.T) {
	tests := []struct {
		name string
		step func(m *moveSteps) func(HTTP) (Session, error)
	}{
		{"old session", func(m *moveSteps) func(HTTP) (Session, error) {
			return func(HTTP) (Session, error) {
				m.h2.endWith(sessionEnded(connect.EndReplaced))
				time.Sleep(30 * time.Millisecond)
				return nil, errUDPBlocked
			}
		}},
		{"new session", func(m *moveSteps) func(HTTP) (Session, error) {
			return func(HTTP) (Session, error) { return nil, sessionEnded(connect.EndReplaced) }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, done := startMove(t, time.Second, tt.step)
			if err := result(t, done); !errors.Is(err, connect.ErrReplaced) {
				t.Errorf("Run = %v, want an error wrapping ErrReplaced", err)
			}
		})
	}
}

// TestOldSessionEndDuringSuccessfulMoveKeepsTheTunnel covers SESSION-04 and
// SESSION-10: while a move is in progress, the old session ending with
// reason 3, reason 0, an unknown reason, no SESSION_END or a reset is part
// of the handoff, and the move completing leaves the tunnel up.
func TestOldSessionEndDuringSuccessfulMoveKeepsTheTunnel(t *testing.T) {
	ends := map[string]error{
		"reason 3":       sessionEnded(connect.EndNewerSession),
		"reason 0":       sessionEnded(connect.EndNoReason),
		"unknown reason": sessionEnded(77),
		"no SESSION_END": nil,
		"reset":          errors.New("stream reset"),
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			h3 := newFakeSession(HTTPH3)
			m, done := startMove(t, time.Second, func(m *moveSteps) func(HTTP) (Session, error) {
				return func(HTTP) (Session, error) {
					// The provider ends the old session as it admits the new.
					if end == nil {
						m.h2.Close()
					} else {
						m.h2.endWith(end)
					}
					time.Sleep(20 * time.Millisecond)
					return h3, nil
				}
			})
			if p := m.rec.waitUp(t); p.Transport != "h3" || p.Fallback {
				t.Fatalf("second Up = %+v, want h3 on the preferred path", p)
			}
			stillRunning(t, done, 100*time.Millisecond)
			// The tunnel carries no traffic, and still the end of the old
			// session reconnects nothing.
			if m.s.count() != 3 {
				t.Errorf("%d dials, want 3: the end of the old session must not reconnect", m.s.count())
			}
		})
	}
}

// TestOldSessionEndAndFailedMoveReconnects covers SESSION-05: when the old
// session ends and the move fails, or doesn't complete within the grace
// period of the old session's end, the run ends so the client reconnects
// with backoff.
func TestOldSessionEndAndFailedMoveReconnects(t *testing.T) {
	t.Run("the move fails", func(t *testing.T) {
		_, done := startMove(t, time.Second, func(m *moveSteps) func(HTTP) (Session, error) {
			return func(HTTP) (Session, error) {
				m.h2.endWith(sessionEnded(connect.EndNewerSession))
				time.Sleep(20 * time.Millisecond)
				return nil, &StatusError{HTTP: HTTPH3, Code: http.StatusServiceUnavailable}
			}
		})
		if err := result(t, done); err == nil || errors.Is(err, connect.ErrReplaced) {
			t.Errorf("Run = %v, want a transient error", err)
		}
	})
	t.Run("the move doesn't complete in time", func(t *testing.T) {
		_, done := startMove(t, 50*time.Millisecond, func(m *moveSteps) func(HTTP) (Session, error) {
			return func(HTTP) (Session, error) {
				m.h2.endWith(sessionEnded(connect.EndNewerSession))
				time.Sleep(300 * time.Millisecond) // a dial that outlasts the grace period
				return nil, errUDPBlocked
			}
		})
		err := result(t, done)
		if err == nil || !strings.Contains(err.Error(), "didn't follow within") {
			t.Fatalf("Run = %v, want it to give up when the new session didn't follow", err)
		}
		if se, ok := errors.AsType[*connect.SessionEndedError](err); !ok || se.Reason != connect.EndNewerSession {
			t.Errorf("Run = %v, want it to wrap the old session's reason 3", err)
		}
	})
}

// TestOldSessionReason2AbandonsTheMove covers SESSION-11: reason 2 on the
// old session ends the move and the run, and the client acts on the reason.
func TestOldSessionReason2AbandonsTheMove(t *testing.T) {
	h3 := newFakeSession(HTTPH3)
	_, done := startMove(t, time.Second, func(m *moveSteps) func(HTTP) (Session, error) {
		return func(HTTP) (Session, error) {
			m.h2.endWith(sessionEnded(connect.EndCredential))
			time.Sleep(30 * time.Millisecond)
			return h3, nil // admitted too late: the move is abandoned
		}
	})
	err := result(t, done)
	if se, ok := errors.AsType[*connect.SessionEndedError](err); !ok || se.Reason != connect.EndCredential {
		t.Fatalf("Run = %v, want SESSION_END reason 2", err)
	}
	waitFor(t, "the abandoned HTTP/3 session to close", h3.closed)
}

// TestNewSessionReason2BeforeTheMoveCompletes covers SESSION-13.
func TestNewSessionReason2BeforeTheMoveCompletes(t *testing.T) {
	m, done := startMove(t, time.Second, func(m *moveSteps) func(HTTP) (Session, error) {
		return func(HTTP) (Session, error) { return nil, sessionEnded(connect.EndCredential) }
	})
	err := result(t, done)
	if se, ok := errors.AsType[*connect.SessionEndedError](err); !ok || se.Reason != connect.EndCredential {
		t.Fatalf("Run = %v, want SESSION_END reason 2", err)
	}
	waitFor(t, "the old session to close", m.h2.closed)
}

// TestRefusedMoveKeepsTheOldSession covers SESSION-12: a new session that is
// refused for its contract version, with a 404, or without an IPv6 prefix
// only fails the move, which keeps the old session and the run.
func TestRefusedMoveKeepsTheOldSession(t *testing.T) {
	versions := http.Header{"Galactic-Contract-Versions": {"0.3"}}
	refusals := map[string]error{
		"contract version": newStatusError(HTTPH3, http.StatusBadRequest, versions),
		"404":              &StatusError{HTTP: HTTPH3, Code: http.StatusNotFound},
		"421":              &StatusError{HTTP: HTTPH3, Code: http.StatusMisdirectedRequest},
		"no IPv6 prefix":   ErrNoAssignment,
	}
	for name, refusal := range refusals {
		t.Run(name, func(t *testing.T) {
			m, done := startMove(t, time.Second, func(*moveSteps) func(HTTP) (Session, error) {
				return returns(nil, refusal)
			})
			waitFor(t, "a second move attempt", func() bool { return m.s.count() >= 4 })
			stillRunning(t, done, 20*time.Millisecond)
			if m.h2.closed() {
				t.Error("a refused move closed the old session")
			}
			m.dev.send(packet("fd00:0:1::1", 9))
			if got := m.h2.sent(t); got[40] != 9 {
				t.Errorf("the old session got %v", got)
			}
		})
	}
}

// TestRefusedCredentialOnTheNewSessionKeepsTheOldSession covers the
// credential half of SESSION-12 as connect-go#70 changes it: while the old
// session is up, a new session whose credential is refused only fails the
// move. TestMoveBackRefusedAfterHTTP2EndedEndsRun covers the old session
// having ended first.
func TestRefusedCredentialOnTheNewSessionKeepsTheOldSession(t *testing.T) {
	m, done := startMove(t, time.Second, func(*moveSteps) func(HTTP) (Session, error) {
		return returns(nil, &StatusError{HTTP: HTTPH3, Code: http.StatusForbidden})
	})
	waitFor(t, "the move back", func() bool { return m.s.count() >= 3 })
	stillRunning(t, done, 50*time.Millisecond)
	if m.h2.closed() {
		t.Error("a refused credential on the new session closed the old one")
	}
	m.dev.send(packet("fd00:0:1::1", 4))
	if got := m.h2.sent(t); got[40] != 4 {
		t.Errorf("the old session got %v", got)
	}
}

// TestSessionEndOutsideAMoveEndsTheRun covers the driver's half of
// SESSION-02, SESSION-03 and SESSION-09: a SESSION_END outside a move ends
// the run with its reason, whatever the reason.
func TestSessionEndOutsideAMoveEndsTheRun(t *testing.T) {
	for _, reason := range []uint64{connect.EndNoReason, connect.EndReplaced, connect.EndCredential, connect.EndNewerSession, 42} {
		h3 := newFakeSession(HTTPH3)
		s := &script{steps: []func(HTTP) (Session, error){returns(h3, nil)}}
		d := newTestDriver(t, Config{}, s)
		done := runDriver(t.Context(), d, newFakeDevice(), newRecorder())
		h3.endWith(sessionEnded(reason))
		err := result(t, done)
		if se, ok := errors.AsType[*connect.SessionEndedError](err); !ok || se.Reason != reason {
			t.Errorf("reason %d: Run = %v", reason, err)
		}
	}
}

// With HTTP/3 failing and moving back off, a reconnect skips HTTP/3 for 30
// seconds, and a change of the host's network ends the skip (MASQUE-06).
func TestSkipWhenMovingBackIsOff(t *testing.T) {
	h2a, h2b, h2c := newFakeSession(HTTPH2), newFakeSession(HTTPH2), newFakeSession(HTTPH2)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked), returns(h2a, nil), // HTTP/3 fails, HTTP/2 serves
		returns(h2b, nil),                              // the reconnect skips HTTP/3
		returns(nil, errUDPBlocked), returns(h2c, nil), // after a network change HTTP/3 is tried again
	}}
	d := newTestDriver(t, Config{H3Retry: H3RetryOff}, s)
	run := func(sess *fakeSession) {
		done := runDriver(t.Context(), d, newFakeDevice(), newRecorder())
		waitFor(t, "an HTTP/2 dial", func() bool { return s.count() > 0 })
		sess.Close()
		result(t, done)
	}
	run(h2a)
	if got := s.dialed(); !slices.Equal(got, []HTTP{HTTPH3, HTTPH2}) {
		t.Fatalf("dials %v, want HTTP/3 then HTTP/2", got)
	}
	run(h2b)
	if got := s.dialed(); !slices.Equal(got, []HTTP{HTTPH3, HTTPH2, HTTPH2}) {
		t.Fatalf("dials %v, want the reconnect to skip HTTP/3", got)
	}
	d.NetworkChanged()
	run(h2c)
	if got := s.dialed(); !slices.Equal(got, []HTTP{HTTPH3, HTTPH2, HTTPH2, HTTPH3, HTTPH2}) {
		t.Fatalf("dials %v, want HTTP/3 tried again after the network changed", got)
	}
}

// The wait between moves back doubles up to 15 minutes, or to H3Retry when
// that is longer, and a change of the network resets it (MASQUE-08).
func TestH3RetryWaitCapAndReset(t *testing.T) {
	for _, tt := range []struct {
		retry time.Duration
		want  []time.Duration
	}{
		{5 * time.Minute, []time.Duration{10 * time.Minute, 15 * time.Minute, 15 * time.Minute}},
		{20 * time.Minute, []time.Duration{20 * time.Minute, 20 * time.Minute}},
		{30 * time.Second, []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute}},
	} {
		d := newTestDriver(t, Config{H3Retry: tt.retry}, &script{})
		for i, want := range tt.want {
			if got := d.h3Failed(); got != want {
				t.Errorf("H3Retry %v: wait after failure %d = %v, want %v", tt.retry, i+1, got, want)
			}
		}
		d.NetworkChanged()
		if got := d.nextH3Wait(); got != tt.retry {
			t.Errorf("H3Retry %v: wait after a network change = %v", tt.retry, got)
		}
		if d.h3Backoff() != 0 {
			t.Errorf("H3Retry %v: HTTP/3 still skipped after a network change", tt.retry)
		}
	}
}

func TestH3RetryValidation(t *testing.T) {
	for _, tt := range []struct {
		retry   time.Duration
		invalid bool
	}{
		{0, false}, {time.Second, false}, {H3RetryOff, false}, {-time.Second, true}, {-2, true},
	} {
		_, err := newDriver(Config{Authority: "192.0.2.10", VPC: "ns/net", H3Retry: tt.retry})
		if got := errors.Is(err, connect.ErrInvalidConfig); got != tt.invalid {
			t.Errorf("H3Retry %v: invalid = %v, want %v (err %v)", tt.retry, got, tt.invalid, err)
		}
	}
	if _, err := newDriver(Config{Authority: "192.0.2.10", VPC: "ns/net", HTTP: "h4"}); !errors.Is(err, connect.ErrInvalidConfig) {
		t.Errorf("an unknown HTTP version: err = %v, want InvalidConfig", err)
	}
}

// updatingSession is a fake session whose network the provider can change.
type updatingSession struct {
	*fakeSession
	mu      sync.Mutex
	network connect.Network
	updates chan struct{}
}

func (s *updatingSession) Network() connect.Network {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.network
}

func (s *updatingSession) networkUpdates() <-chan struct{} { return s.updates }

// change makes nw the session's network and signals the update.
func (s *updatingSession) change(nw connect.Network) {
	s.mu.Lock()
	s.network = nw
	s.mu.Unlock()
	select {
	case s.updates <- struct{}{}:
	default:
	}
}

// upHook is a reporter that runs hook during its first Up and records every
// network it was told.
type upHook struct {
	*recorder
	hook func()
	once sync.Once
	nmu  sync.Mutex
	nets []connect.Network
	got  chan connect.Network
}

func (r *upHook) Up(nw connect.Network, p connect.Path) {
	r.nmu.Lock()
	r.nets = append(r.nets, nw)
	r.nmu.Unlock()
	r.got <- nw
	r.once.Do(r.hook)
}

// TestUpdateDuringTheFirstUpIsDelivered checks that the network the caller is
// first told is the one later updates are compared with: a provider update
// that lands while the first Up is being reported must still reach the
// caller, without a reconnect.
func TestUpdateDuringTheFirstUpIsDelivered(t *testing.T) {
	a := connect.Network{Prefix: testPrefix, Address: testPrefix.Addr().Next(), MTU: InnerMTU}
	b := a
	b.Routes = []netip.Prefix{netip.MustParsePrefix("fd20::/32")}
	sess := &updatingSession{fakeSession: newFakeSession(HTTPH3), network: a, updates: make(chan struct{}, 1)}
	rep := &upHook{recorder: newRecorder(), got: make(chan connect.Network, 4)}
	rep.hook = func() { sess.change(b) } // the provider updates after the first snapshot was read
	s := &script{steps: []func(HTTP) (Session, error){returns(sess, nil)}}
	d := newTestDriver(t, Config{}, s)
	done := runDriver(t.Context(), d, newFakeDevice(), rep)

	for i, want := range []connect.Network{a, b} {
		select {
		case got := <-rep.got:
			if !sameNetwork(got, want) {
				t.Fatalf("Up %d reported %v, want %v", i+1, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Up %d never came: the update was lost", i+1)
		}
	}
	stillRunning(t, done, 50*time.Millisecond)
	if s.count() != 1 {
		t.Errorf("%d dials; the update must not reconnect", s.count())
	}
}
