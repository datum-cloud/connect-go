// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// credRecorder is a recorder that is also a connect.CredentialFetcher, as
// the Client's reporter is. next answers the nth fetch, counted from 1.
type credRecorder struct {
	*recorder
	next func(n int) (connect.Credential, error)

	mu      sync.Mutex
	fetches int
	logs    syncBuffer
}

func newCredRecorder(next func(n int) (connect.Credential, error)) *credRecorder {
	return &credRecorder{recorder: newRecorder(), next: next}
}

func (r *credRecorder) Credential(context.Context) (connect.Credential, error) {
	r.mu.Lock()
	r.fetches++
	n := r.fetches
	r.mu.Unlock()
	return r.next(n)
}

func (r *credRecorder) Logger() *slog.Logger { return slog.New(slog.NewTextHandler(&r.logs, nil)) }

// syncBuffer is a bytes.Buffer safe for the driver's goroutines to log to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// tokenDialer answers dials through answer, given the dial's number counted
// from 1, its HTTP version and its token, and records each dial.
type tokenDialer struct {
	answer func(n int, h HTTP, token string) (Session, error)

	mu    sync.Mutex
	dials []dialed
}

type dialed struct {
	h     HTTP
	token string
	at    time.Time
}

func (td *tokenDialer) dial(_ context.Context, _ Config, h HTTP, token string) (Session, error) {
	td.mu.Lock()
	td.dials = append(td.dials, dialed{h: h, token: token, at: time.Now()})
	n := len(td.dials)
	td.mu.Unlock()
	return td.answer(n, h, token)
}

// moveBacks returns the HTTP/3 dials after the first, the attempts to move
// back.
func (td *tokenDialer) moveBacks() []dialed {
	td.mu.Lock()
	defer td.mu.Unlock()
	var out []dialed
	for _, d := range td.dials[1:] {
		if d.h == HTTPH3 {
			out = append(out, d)
		}
	}
	return out
}

func moveBackTokens(td *tokenDialer) []string {
	var out []string
	for _, d := range td.moveBacks() {
		out = append(out, d.token)
	}
	return out
}

func newTokenDriver(t *testing.T, cfg Config, td *tokenDialer) *driver {
	t.Helper()
	d := newTestDriver(t, cfg, &script{})
	d.dial = td.dial
	return d
}

func notDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("Run returned %v; the HTTP/2 session still works", err)
	default:
	}
}

// A short-lived credential expires after Run began: the move back must send
// the source's current credential, not the one Run started with.
func TestMoveBackFetchesFreshCredential(t *testing.T) {
	h2, h3 := newFakeSession(HTTPH2), newFakeSession(HTTPH3)
	var mu sync.Mutex
	valid := "t" // the credential Run starts with
	td := &tokenDialer{answer: func(n int, h HTTP, token string) (Session, error) {
		mu.Lock()
		defer mu.Unlock()
		if token != valid {
			return nil, &StatusError{HTTP: h, Code: http.StatusUnauthorized}
		}
		switch {
		case n == 1:
			return nil, errUDPBlocked
		case h == HTTPH2:
			valid = "t2" // the first credential expires once HTTP/2 is up
			return h2, nil
		default:
			return h3, nil
		}
	}}
	src := newCredRecorder(func(n int) (connect.Credential, error) {
		return connect.BearerToken(fmt.Sprintf("t%d", n+1)), nil
	})
	d := newTokenDriver(t, Config{H3Retry: 5 * time.Millisecond}, td)
	done := runDriver(t.Context(), d, newFakeDevice(), src)

	if p := src.waitUp(t); p.Transport != "h2" {
		t.Fatalf("first Up = %+v, want h2", p)
	}
	if p := src.waitUp(t); p.Transport != "h3" {
		t.Fatalf("second Up = %+v, want h3", p)
	}
	notDone(t, done)
	if got := moveBackTokens(td); !slices.Equal(got, []string{"t2"}) {
		t.Errorf("move-back tokens = %q, want [t2], the fetched credential", got)
	}
}

// A refused move back leaves the HTTP/2 session forwarding, and the next
// attempt asks for a credential again.
func TestMoveBackRefusedCredentialKeepsHTTP2(t *testing.T) {
	h2, h3 := newFakeSession(HTTPH2), newFakeSession(HTTPH3)
	second, release := make(chan struct{}), make(chan struct{})
	td := &tokenDialer{answer: func(n int, h HTTP, _ string) (Session, error) {
		switch {
		case n == 1:
			return nil, errUDPBlocked
		case h == HTTPH2:
			return h2, nil
		case n == 3:
			return nil, &StatusError{HTTP: h, Code: http.StatusForbidden}
		default:
			close(second)
			<-release
			return h3, nil
		}
	}}
	src := newCredRecorder(func(n int) (connect.Credential, error) {
		return connect.BearerToken(fmt.Sprintf("m%d", n)), nil
	})
	d := newTokenDriver(t, Config{H3Retry: 5 * time.Millisecond}, td)
	dev := newFakeDevice()
	done := runDriver(t.Context(), d, dev, src)
	src.waitUp(t)

	select {
	case <-second:
	case err := <-done:
		t.Fatalf("Run returned %v after the refused move back, want it to stay on HTTP/2", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no second move back after the refusal")
	}
	if h2.closed() {
		t.Fatal("a refused move back closed the HTTP/2 session")
	}
	dev.send(packet("fd00:0:1::1", 9))
	if got := h2.sent(t); got[40] != 9 {
		t.Errorf("HTTP/2 session got %v", got)
	}
	notDone(t, done)
	if !strings.Contains(src.logs.String(), "refused the credential") {
		t.Errorf("logs don't report the refusal:\n%s", src.logs.String())
	}

	close(release)
	if p := src.waitUp(t); p.Transport != "h3" {
		t.Fatalf("Up = %+v, want h3", p)
	}
	if w := d.nextH3Wait(); w != 5*time.Millisecond {
		t.Errorf("retry wait = %v after the completed move, want 5ms, reset to H3Retry (MASQUE-08)", w)
	}
	if got := moveBackTokens(td); !slices.Equal(got, []string{"m1", "m2"}) {
		t.Errorf("move-back tokens = %q, want [m1 m2], one fetch per attempt", got)
	}
}

// Once the provider has ended the HTTP/2 session too, a refused move back
// ends Run so the Client refetches the credential.
func TestMoveBackRefusedAfterHTTP2EndedEndsRun(t *testing.T) {
	h2 := newFakeSession(HTTPH2)
	refusal := &StatusError{HTTP: HTTPH3, Code: http.StatusUnauthorized}
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(h2, nil),
		func(HTTP) (Session, error) {
			h2.Close()
			time.Sleep(50 * time.Millisecond) // the end reaches Run first
			return nil, refusal
		},
	}}
	d := newTestDriver(t, Config{H3Retry: 5 * time.Millisecond}, s)
	rec := newRecorder()
	done := runDriver(t.Context(), d, newFakeDevice(), rec)
	rec.waitUp(t)

	err := result(t, done)
	if !errors.Is(err, connect.ErrCredentialRefused) {
		t.Errorf("Run = %v, want ErrCredentialRefused so the Client refetches", err)
	}
	if se, ok := errors.AsType[*StatusError](err); !ok || se.Code != http.StatusUnauthorized {
		t.Errorf("Run = %v, want it to wrap the 401", err)
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Errorf("Run = %v, want it to wrap the HTTP/2 end", err)
	}
	if w := d.nextH3Wait(); w != 5*time.Millisecond {
		t.Errorf("retry wait = %v; a refused credential isn't an HTTP/3 failure", w)
	}
}

// A credential source that fails during a move back leaves HTTP/2 running,
// and its error, which can hold credential material, stays out of the logs.
func TestMoveBackWithoutCredentialKeepsHTTP2(t *testing.T) {
	h2, h3 := newFakeSession(HTTPH2), newFakeSession(HTTPH3)
	td := &tokenDialer{answer: func(n int, h HTTP, _ string) (Session, error) {
		switch {
		case n == 1:
			return nil, errUDPBlocked
		case h == HTTPH2:
			return h2, nil
		default:
			return h3, nil
		}
	}}
	src := newCredRecorder(func(n int) (connect.Credential, error) {
		if n == 1 {
			return nil, errors.New("keychain said secret-xyz")
		}
		return connect.BearerToken("fresh"), nil
	})
	d := newTokenDriver(t, Config{H3Retry: 5 * time.Millisecond}, td)
	done := runDriver(t.Context(), d, newFakeDevice(), src)
	src.waitUp(t)

	if p := src.waitUp(t); p.Transport != "h3" {
		t.Fatalf("Up = %+v, want h3 after the source recovered", p)
	}
	notDone(t, done)
	if got := moveBackTokens(td); !slices.Equal(got, []string{"fresh"}) {
		t.Errorf("move-back tokens = %q, want [fresh]; no dial without a credential", got)
	}
	if logs := src.logs.String(); strings.Contains(logs, "secret-xyz") {
		t.Errorf("logs carry the credential source's error:\n%s", logs)
	}
}

// A 503 with a Retry-After during a move back schedules the next attempt at
// that time and leaves the HTTP/3 backoff as it was.
func TestMoveBackRetryAfterSchedulesRetry(t *testing.T) {
	const after = 300 * time.Millisecond
	h2, h3 := newFakeSession(HTTPH2), newFakeSession(HTTPH3)
	var d *driver
	waitAtRetry := make(chan time.Duration, 1)
	td := &tokenDialer{answer: func(n int, h HTTP, _ string) (Session, error) {
		switch {
		case n == 1:
			return nil, errUDPBlocked
		case h == HTTPH2:
			return h2, nil
		case n == 3:
			return nil, &StatusError{HTTP: h, Code: http.StatusServiceUnavailable, retryAfter: after}
		default:
			waitAtRetry <- d.nextH3Wait()
			return h3, nil
		}
	}}
	d = newTokenDriver(t, Config{H3Retry: 5 * time.Millisecond}, td)
	rec := newRecorder()
	done := runDriver(t.Context(), d, newFakeDevice(), rec)
	rec.waitUp(t)

	if p := rec.waitUp(t); p.Transport != "h3" {
		t.Fatalf("Up = %+v, want h3", p)
	}
	notDone(t, done)
	if w := <-waitAtRetry; w != 5*time.Millisecond {
		t.Errorf("retry wait = %v after a 503 with Retry-After, want 5ms, unchanged", w)
	}
	mb := td.moveBacks()
	if len(mb) != 2 {
		t.Fatalf("%d move backs, want 2", len(mb))
	}
	if gap := mb[1].at.Sub(mb[0].at); gap < after-50*time.Millisecond {
		t.Errorf("second move back came %v after the 503, want about %v, its Retry-After", gap, after)
	}
}

// A move back without an accepted credential, refused with a 401 or a 403 or
// not supplied by the source, keeps the HTTP/2 session and the run
// (SESSION-12) and doubles the wait before the next one (MASQUE-10).
func TestMoveBackWithoutAcceptedCredentialDoublesTheWait(t *testing.T) {
	for _, tt := range []struct {
		name string
		code int // the first move back's refusal, or 0 when the source fails
	}{
		{"401", http.StatusUnauthorized},
		{"403", http.StatusForbidden},
		{"no credential", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h2 := newFakeSession(HTTPH2)
			var d *driver
			waitAtRetry, release := make(chan time.Duration, 1), make(chan struct{})
			t.Cleanup(func() { close(release) })
			td := &tokenDialer{answer: func(n int, h HTTP, token string) (Session, error) {
				switch {
				case n == 1:
					return nil, errUDPBlocked
				case h == HTTPH2:
					return h2, nil
				case token == "m1":
					return nil, &StatusError{HTTP: h, Code: tt.code}
				default:
					waitAtRetry <- d.nextH3Wait()
					<-release
					return nil, errUDPBlocked
				}
			}}
			src := newCredRecorder(func(n int) (connect.Credential, error) {
				if n == 1 && tt.code == 0 {
					return nil, errors.New("no credential")
				}
				return connect.BearerToken(fmt.Sprintf("m%d", n)), nil
			})
			d = newTokenDriver(t, Config{H3Retry: 5 * time.Millisecond}, td)
			dev := newFakeDevice()
			done := runDriver(t.Context(), d, dev, src)
			src.waitUp(t)

			select {
			case w := <-waitAtRetry:
				if w != 10*time.Millisecond {
					t.Errorf("retry wait = %v after one failure, want 10ms, doubled once", w)
				}
			case err := <-done:
				t.Fatalf("Run returned %v after the failed move back, want it to stay on HTTP/2", err)
			case <-time.After(5 * time.Second):
				t.Fatal("no second move back")
			}
			if h2.closed() {
				t.Error("the failed move back closed the HTTP/2 session")
			}
			dev.send(packet("fd00:0:1::1", 9))
			if got := h2.sent(t); got[40] != 9 {
				t.Errorf("HTTP/2 session got %v", got)
			}
			notDone(t, done)
		})
	}
}

// A Retry-After longer than the longest wait between moves back, 15 minutes
// here, is cut to it (MASQUE-08).
func TestMoveBackRetryAfterIsCapped(t *testing.T) {
	h2 := newFakeSession(HTTPH2)
	td := &tokenDialer{answer: func(n int, h HTTP, _ string) (Session, error) {
		switch {
		case n == 1:
			return nil, errUDPBlocked
		case h == HTTPH2:
			return h2, nil
		default:
			return nil, &StatusError{HTTP: h, Code: http.StatusServiceUnavailable, retryAfter: time.Hour}
		}
	}}
	src := newCredRecorder(func(int) (connect.Credential, error) { return connect.BearerToken("t"), nil })
	d := newTokenDriver(t, Config{H3Retry: 5 * time.Millisecond}, td)
	done := runDriver(t.Context(), d, newFakeDevice(), src)
	src.waitUp(t)

	waitFor(t, "the refusal in the log", func() bool { return strings.Contains(src.logs.String(), "refused until later") })
	if logs := src.logs.String(); !strings.Contains(logs, "retry_in=15m0s") {
		t.Errorf("logs don't show a wait of 15m0s for a Retry-After of an hour:\n%s", logs)
	}
	if w := d.nextH3Wait(); w != 5*time.Millisecond {
		t.Errorf("retry wait = %v after a 503 with Retry-After, want 5ms, unchanged", w)
	}
	notDone(t, done)
}
