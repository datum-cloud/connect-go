// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"math"
	"net/http"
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
