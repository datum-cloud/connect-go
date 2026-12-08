// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/core"
)

// runWithExampleReader runs c the way ExampleClient and the README do: a
// goroutine reads Events until ctx ends, and once Run returns the caller
// cancels ctx and waits for the reader. Each event the reader takes is
// sent on seen. It returns Run's error and whether the reader stopped
// within a few seconds of Run returning.
func runWithExampleReader(parent context.Context, c *Client, seen chan<- State) (runErr error, readerStopped bool) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			var ev Event
			select {
			case <-ctx.Done():
				return
			case ev = <-c.Events():
			}
			seen <- ev.State
		}
	}()

	runErr = c.Run(ctx, nil)
	cancel()
	select {
	case <-readerDone:
		return runErr, true
	case <-time.After(5 * time.Second):
		return runErr, false
	}
}

// TestExampleReaderStopsOnTerminalError checks that the example's reader
// stops when Run returns a terminal error, although no event follows the
// terminal one.
func TestExampleReaderStopsOnTerminalError(t *testing.T) {
	d := &fakeDriver{steps: []step{func(context.Context, Credential, core.Reporter) error {
		return errors.Join(ErrReplaced, errors.New("closed by provider"))
	}}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	seen := make(chan State, 16)

	err, stopped := runWithExampleReader(context.Background(), c, seen)
	if !errors.Is(err, ErrReplaced) {
		t.Errorf("Run = %v, want ErrReplaced", err)
	}
	if !stopped {
		t.Fatal("reader still running after Run returned a terminal error")
	}
}

// TestExampleReaderStopsOnCancel checks that the example's reader stops
// when the caller cancels Run, once it has taken every event Run sent.
func TestExampleReaderStopsOnCancel(t *testing.T) {
	d := &fakeDriver{steps: []step{upAndWait(Path{Transport: "h3"})}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t")}})
	seen := make(chan State, 16)
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	type result struct {
		err     error
		stopped bool
	}
	done := make(chan result, 1)
	go func() {
		err, stopped := runWithExampleReader(parent, c, seen)
		done <- result{err, stopped}
	}()

	timeout := time.After(5 * time.Second)
	for up := false; !up; {
		select {
		case s := <-seen:
			up = s == StateUp
		case <-timeout:
			t.Fatal("reader saw no up event")
		}
	}
	cancelParent()

	select {
	case r := <-done:
		if r.err != nil {
			t.Errorf("Run = %v, want nil after cancel", r.err)
		}
		if !r.stopped {
			t.Fatal("reader still running after Run returned on cancel")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
