// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/core"
)

// unavailableError is a provider's 503, with the Retry-After delay it
// carried, or zero for none, as masque.StatusError reports it.
type unavailableError struct{ retryAfter time.Duration }

func (e *unavailableError) Error() string             { return "provider refused the request: 503" }
func (e *unavailableError) RetryAfter() time.Duration { return e.retryAfter }

// runTimes records when each Run of a fake driver started.
type runTimes struct {
	mu sync.Mutex
	at []time.Time
}

func (r *runTimes) refuse(retryAfter time.Duration) step {
	return func(context.Context, Credential, core.Reporter) error {
		r.mu.Lock()
		r.at = append(r.at, time.Now())
		r.mu.Unlock()
		return fmt.Errorf("masque: dial: %w", &unavailableError{retryAfter: retryAfter})
	}
}

func (r *runTimes) get() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.at...)
}

func TestRetryAfterSetsTheWait(t *testing.T) {
	const max = 100 * time.Millisecond
	tests := []struct {
		name       string
		retryAfter time.Duration
		// want is the waits logged after two refusals and one other
		// failure. The backoff doubles from its own value, not from the
		// Retry-After delay.
		want []time.Duration
	}{
		{"no Retry-After", 0, []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond}},
		{"Retry-After shorter than the backoff", time.Microsecond, []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond}},
		{"Retry-After longer than the backoff", 40 * time.Millisecond, []time.Duration{40 * time.Millisecond, 40 * time.Millisecond, 4 * time.Millisecond}},
		{"Retry-After capped at Backoff.Max", time.Hour, []time.Duration{max, max, 4 * time.Millisecond}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			times := &runTimes{}
			steps := []step{times.refuse(tt.retryAfter), times.refuse(tt.retryAfter), failing, upAndWait(Path{Transport: "h3"})}
			h := &retryLog{}
			c, err := newFake(&fakeDriver{steps: steps}, Config{
				Credential: &seqSource{creds: []Credential{BearerToken("t")}},
				Backoff:    Backoff{Initial: time.Millisecond, Max: max},
				Logger:     slog.New(h),
			})
			if err != nil {
				t.Fatal(err)
			}
			run(t.Context(), c)
			waitState(t, c, StateUp)

			if got := h.get(); !slices.Equal(got, tt.want) {
				t.Errorf("waits = %v, want %v", got, tt.want)
			}
			at := times.get()
			if len(at) != 2 {
				t.Fatalf("refused runs = %d, want 2", len(at))
			}
			if gap := at[1].Sub(at[0]); gap < tt.want[0] {
				t.Errorf("second attempt %v after the first, want at least %v", gap, tt.want[0])
			}
		})
	}
}

func TestNetworkChangedCutsRetryAfterShort(t *testing.T) {
	times := &runTimes{}
	steps := []step{times.refuse(time.Hour), upAndWait(Path{Transport: "h3"})}
	c, err := newFake(&fakeDriver{steps: steps}, Config{
		Credential: &seqSource{creds: []Credential{BearerToken("t")}},
		Backoff:    Backoff{Initial: time.Millisecond, Max: time.Hour},
		Logger:     slog.New(&retryLog{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	run(t.Context(), c)
	waitState(t, c, StateDown)
	c.NetworkChanged()
	waitState(t, c, StateUp)
}
