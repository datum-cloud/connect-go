// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"math"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		value string
		want  time.Duration
	}{
		{"", 0},
		{"0", 0},
		{"30", 30 * time.Second},
		{" 30 ", 30 * time.Second},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0}, // in the past
		{"Fri, 02 Jan 2026 03:04:05 GMT", 0},               // now
		{"-5", 0},
		{"+5", 0},
		{"1.5", 0},
		{"30s", 0},
		{"soon", 0},
		{"99999999999999999999999", math.MaxInt64},
		{"99999999999999999999999x", 0}, // overflows before the bad byte
		{"99999999999999999999999 1", 0},
		{"9223372037", math.MaxInt64}, // seconds that overflow a Duration
	}
	for _, tt := range tests {
		if got := parseRetryAfter(tt.value, now); got != tt.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", tt.value, got, tt.want)
		}
	}
}

func TestRetryAfterOnlyOn503(t *testing.T) {
	h := http.Header{"Retry-After": {"30"}}
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway} {
		if got := newStatusError(HTTPH3, code, h).RetryAfter(); got != 0 {
			t.Errorf("RetryAfter for %d = %v, want 0", code, got)
		}
	}
	if got := newStatusError(HTTPH2, http.StatusServiceUnavailable, h).RetryAfter(); got != 30*time.Second {
		t.Errorf("RetryAfter for 503 = %v, want 30s", got)
	}
}

// A 503 with a Retry-After on HTTP/3 still falls back to HTTP/2 in the same
// attempt, but doesn't make the next attempt skip HTTP/3: the provider is
// releasing the connector's previous session, which says nothing about the
// HTTP/3 path. A 503 without one, as for a failed MTU probe, does.
func TestRetryAfterDoesNotSkipHTTP3(t *testing.T) {
	later := newStatusError(HTTPH3, http.StatusServiceUnavailable, http.Header{"Retry-After": {"5"}})
	laterH2 := newStatusError(HTTPH2, http.StatusServiceUnavailable, http.Header{"Retry-After": {"5"}})
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, later), returns(nil, laterH2), // both versions refused while the provider releases
		returns(nil, later), returns(nil, laterH2), // the next attempt tries HTTP/3 first again
	}}
	d := newTestDriver(t, Config{}, s)
	for range 2 {
		_, _, err := d.connect(t.Context(), d.cfg, "t", nopReporter{}.Logger())
		if se, ok := errors.AsType[*StatusError](err); !ok || se.RetryAfter() != 5*time.Second {
			t.Fatalf("connect = %v, want the 503 with its Retry-After", err)
		}
		if wait := d.h3Backoff(); wait != 0 {
			t.Errorf("HTTP/3 backs off for %v after a 503 with a Retry-After", wait)
		}
	}
	if got := s.dialed(); !slices.Equal(got, []HTTP{HTTPH3, HTTPH2, HTTPH3, HTTPH2}) {
		t.Errorf("dials %v, want HTTP/3 then HTTP/2 on each attempt", got)
	}

	mtu := newStatusError(HTTPH3, http.StatusServiceUnavailable, nil)
	s = &script{steps: []func(HTTP) (Session, error){returns(nil, mtu), returns(newFakeSession(HTTPH2), nil)}}
	d = newTestDriver(t, Config{}, s)
	sess, fallback, err := d.connect(t.Context(), d.cfg, "t", nopReporter{}.Logger())
	if err != nil || !fallback {
		t.Fatalf("connect = %v, fallback %v; want HTTP/2", err, fallback)
	}
	sess.Close()
	if d.h3Backoff() == 0 {
		t.Error("a 503 without a Retry-After didn't back HTTP/3 off")
	}
}
