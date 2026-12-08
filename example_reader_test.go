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
// goroutine reads Events, and once Run returns the caller tells it so and
// waits for it, after it has taken the events Run sent before returning.
// Each event the reader takes is sent on seen. It returns Run's error and
// whether the reader stopped within a few seconds of Run returning.
//
// TestREADMEEventReaderMatchesExampleClient checks that the code from
// runDone through close(runDone) matches the examples' copy.
func runWithExampleReader(parent context.Context, c *Client, seen chan<- State) (runErr error, readerStopped bool) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	runDone := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		handle := func(ev Event) bool {
			seen <- ev.State
			return true
		}
		for {
			select {
			case ev := <-c.Events():
				if !handle(ev) {
					return
				}
			case <-runDone:
				for {
					select {
					case ev := <-c.Events():
						if !handle(ev) {
							return
						}
					default:
						return
					}
				}
			}
		}
	}()

	runErr = c.Run(ctx, nil)
	close(runDone)
	select {
	case <-readerDone:
		return runErr, true
	case <-time.After(5 * time.Second):
		return runErr, false
	}
}

// TestExampleReaderStopsOnTerminalError checks that the example's reader
// takes the terminal event and then stops when Run returns, although no
// event follows the terminal one.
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
	close(seen)
	var last State
	for s := range seen {
		last = s
	}
	if last != StateReplaced {
		t.Errorf("last event the reader took = %v, want %v", last, StateReplaced)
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
