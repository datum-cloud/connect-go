// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/core"
)

// sourceMarker stands in for credential material a source's error might
// carry.
const sourceMarker = "SECRET-MARKER-7f3a"

// markerError is a source error whose text holds sourceMarker.
type markerError struct{ detail string }

func (e *markerError) Error() string { return "keychain: " + e.detail + " " + sourceMarker }

// fetch is one credential source result.
type fetch struct {
	cred Credential
	err  error
}

// scriptSource returns its results in order, repeating the last.
type scriptSource struct {
	mu      sync.Mutex
	results []fetch
}

func (s *scriptSource) Credential(context.Context) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.results[0]
	if len(s.results) > 1 {
		s.results = s.results[1:]
	}
	return r.cred, r.err
}

// logBuffer is an io.Writer safe for the client's concurrent logging.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestSourceErrorStaysOutOfLogs covers a credential source error on the
// first fetch and on both refetches, after a refusal and after the provider
// retired a session's credential. At every log level the logs never hold
// the source's text, the Down event still carries the source's error, and
// Run retries until the source recovers.
func TestSourceErrorStaysOutOfLogs(t *testing.T) {
	srcErr := func() error { return &markerError{detail: "locked"} }
	scenarios := []struct {
		name    string
		steps   []step
		results []fetch
		want    []Credential // the credentials the driver sees
	}{
		{
			name:    "initial fetch",
			steps:   []step{upAndWait(Path{Transport: "h3"})},
			results: []fetch{{err: srcErr()}, {err: srcErr()}, {cred: BearerToken("t")}},
			want:    []Credential{BearerToken("t")},
		},
		{
			name:    "refetch after refusal",
			steps:   []step{refused, upAndWait(Path{Transport: "h3"})},
			results: []fetch{{cred: BearerToken("a")}, {err: srcErr()}, {cred: BearerToken("b")}},
			want:    []Credential{BearerToken("a"), BearerToken("b")},
		},
		{
			name:    "refetch after retired credential",
			steps:   []step{endsWith(core.EndCredential, true), upAndWait(Path{Transport: "h3"})},
			results: []fetch{{cred: BearerToken("a")}, {err: srcErr()}, {cred: BearerToken("b")}},
			want:    []Credential{BearerToken("a"), BearerToken("b")},
		},
	}
	levels := []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}

	for _, sc := range scenarios {
		for _, level := range levels {
			t.Run(sc.name+"/"+level.String(), func(t *testing.T) {
				logs := &logBuffer{}
				d := &fakeDriver{steps: append([]step(nil), sc.steps...)}
				c, err := newFake(d, Config{
					Credential: &scriptSource{results: append([]fetch(nil), sc.results...)},
					Backoff:    Backoff{Initial: time.Millisecond, Max: 2 * time.Millisecond},
					Logger:     slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: level})),
				})
				if err != nil {
					t.Fatal(err)
				}
				run(t.Context(), c)

				ev := waitSourceDown(t, c)
				var me *markerError
				if !errors.As(ev.Err, &me) || me.detail != "locked" {
					t.Errorf("Down error = %v, want the source's *markerError", ev.Err)
				}
				if !strings.Contains(ev.Err.Error(), sourceMarker) {
					t.Errorf("Down error %q lost the source's text", ev.Err)
				}
				waitState(t, c, StateUp)
				if got := d.usedCreds(); !equalCreds(got, sc.want) {
					t.Errorf("driver saw %v, want %v", got, sc.want)
				}

				out := logs.String()
				if strings.Contains(out, sourceMarker) {
					t.Errorf("logs hold the source's error text:\n%s", out)
				}
				// The failure is still logged, without its text, wherever
				// the level lets a warning through.
				if level <= slog.LevelWarn && !strings.Contains(out, "credential source failed") {
					t.Errorf("logs lack the withheld source failure:\n%s", out)
				}
			})
		}
	}
}

// waitSourceDown reads events until a Down that carries a source error.
func waitSourceDown(t *testing.T, c *Client) Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev := <-c.Events():
			if _, ok := errors.AsType[*markerError](ev.Err); ev.State == StateDown && ok {
				return ev
			}
		case <-timeout:
			t.Fatal("no Down event with the source's error")
		}
	}
}

func equalCreds(a, b []Credential) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
