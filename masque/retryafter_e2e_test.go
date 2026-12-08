// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// A provider's 503 hands its Retry-After to the client on both HTTP
// versions, in either form, and a malformed value is ignored.
func TestRefusalCarriesRetryAfter(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		min    time.Duration
		max    time.Duration
	}{
		{"delta-seconds", http.Header{"Retry-After": {"120"}}, 120 * time.Second, 120 * time.Second},
		{"HTTP-date", http.Header{"Retry-After": {time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)}}, 58 * time.Minute, time.Hour},
		{"malformed", http.Header{"Retry-After": {"in a bit"}}, 0, 0},
		{"none", nil, 0, 0},
	}
	for _, h := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
		for _, tt := range tests {
			t.Run(string(h)+"/"+tt.name, func(t *testing.T) {
				p := masquetest.New(t, masquetest.Options{})
				p.Refuse(http.StatusServiceUnavailable, tt.header)
				sess, err := masque.Dial(t.Context(), p.Config(), h, p.Token())
				if err == nil {
					sess.Close()
					t.Fatal("Dial admitted a refused request")
				}
				se, ok := errors.AsType[*masque.StatusError](err)
				if !ok || se.Code != http.StatusServiceUnavailable {
					t.Fatalf("Dial = %v, want a 503 StatusError", err)
				}
				if got := se.RetryAfter(); got < tt.min || got > tt.max {
					t.Errorf("RetryAfter = %v, want between %v and %v", got, tt.min, tt.max)
				}
			})
		}
	}
}

// A Client refused with a 503 and a Retry-After waits that long before it
// reconnects, although its own backoff is much shorter.
func TestClientWaitsOutRetryAfter(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	p.Refuse(http.StatusServiceUnavailable, http.Header{"Retry-After": {"1"}})
	h := startWithBackoff(t, p.Config(), credential.Static(p.Token()), connect.Backoff{Initial: 10 * time.Millisecond, Max: 10 * time.Second})

	_, next := h.wait(t, 0, isState(connect.StateDown))
	downAt := time.Now()
	p.Refuse(0, nil)
	// The refused HTTP/3 attempt backs HTTP/3 off, so the client may come
	// back on HTTP/2 first.
	h.wait(t, next, func(ev connect.Event) bool {
		return ev.State == connect.StateUp || ev.State == connect.StateFallback
	})
	if waited := time.Since(downAt); waited < 900*time.Millisecond {
		t.Errorf("reconnected %v after the refusal, want about 1s", waited)
	}
}
