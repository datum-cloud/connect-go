// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	connect "go.datum.net/connect-go/internal/core"
)

// TestRefusalsMapToErrors covers MASQUE-04: each provider refusal of the
// HTTP/3 request maps to the error and transport choice in the contract's
// Refusals table.
func TestRefusalsMapToErrors(t *testing.T) {
	tests := []struct {
		code int
		// want is the error Run returns; nil means the client falls back
		// to HTTP/2 and comes up.
		want     func(error) bool
		wantDial []Transport
	}{
		{http.StatusUnauthorized, isCredentialRefused, []Transport{TransportH3}},
		{http.StatusForbidden, isCredentialRefused, []Transport{TransportH3}},
		{http.StatusBadRequest, isStatus(http.StatusBadRequest), []Transport{TransportH3}},
		{http.StatusNotFound, isStatus(http.StatusNotFound), []Transport{TransportH3}},
		{http.StatusMisdirectedRequest, isStatus(http.StatusMisdirectedRequest), []Transport{TransportH3}},
		{http.StatusServiceUnavailable, nil, []Transport{TransportH3, TransportH2}},
		{http.StatusInternalServerError, nil, []Transport{TransportH3, TransportH2}},
		{http.StatusBadGateway, nil, []Transport{TransportH3, TransportH2}},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.code), func(t *testing.T) {
			h2 := newFakeSession(TransportH2)
			s := &script{steps: []func(Transport) (Session, error){
				returns(nil, &StatusError{Transport: TransportH3, Code: tt.code}),
				returns(h2, nil),
			}}
			d := newTestDriver(t, Config{H3Retry: -1}, s)
			rec := newRecorder()
			done := runDriver(t.Context(), d, newFakeDevice(), rec)

			if tt.want == nil {
				if p := rec.waitUp(t); p.Transport != "h2" || !p.Fallback {
					t.Errorf("Up path = %+v, want an h2 fallback", p)
				}
				h2.Close()
				result(t, done)
			} else if err := result(t, done); !tt.want(err) {
				t.Errorf("Run = %v, want the refusal's error", err)
			}
			if got := s.dialed(); !slices.Equal(got, tt.wantDial) {
				t.Errorf("dialed %v, want %v", got, tt.wantDial)
			}
		})
	}
}

func isCredentialRefused(err error) bool { return errors.Is(err, connect.ErrCredentialRefused) }

func isStatus(code int) func(error) bool {
	return func(err error) bool {
		se, ok := errors.AsType[*StatusError](err)
		return ok && se.Code == code && !errors.Is(err, connect.ErrCredentialRefused)
	}
}

// dropCounter is a connect.Reporter that counts sent and dropped packets.
type dropCounter struct {
	*recorder
	sent, dropped atomic.Int64
}

func (r *dropCounter) Sent(int)             { r.sent.Add(1) }
func (r *dropCounter) Dropped()             { r.dropped.Add(1) }
func (r *dropCounter) Logger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestSourceOutsidePrefixIsDroppedAndCounted covers MASQUE-17: a device
// packet whose source is outside the assigned prefix isn't sent, is counted
// as dropped, and doesn't end the session.
func TestSourceOutsidePrefixIsDroppedAndCounted(t *testing.T) {
	for _, transport := range []Transport{TransportH3, TransportH2} {
		t.Run(string(transport), func(t *testing.T) {
			sess := newFakeSession(transport)
			s := &script{steps: []func(Transport) (Session, error){returns(sess, nil)}}
			d := newTestDriver(t, Config{Transport: transport, H3Retry: -1}, s)
			dev, rec := newFakeDevice(), &dropCounter{recorder: newRecorder()}
			done := runDriver(t.Context(), d, dev, rec)
			rec.waitUp(t)

			dev.send(packet("fd00:0:2::1", 1)) // outside testPrefix
			dev.send(packet("fe80::1", 2))     // link-local, as the kernel sends
			dev.send(packet("fd00:0:1::1", 3)) // inside testPrefix
			if got := sess.sent(t); got[40] != 3 {
				t.Errorf("the session got packet %d, want only 3", got[40])
			}
			if got := rec.dropped.Load(); got != 2 {
				t.Errorf("dropped = %d, want 2", got)
			}
			if got := rec.sent.Load(); got != 1 {
				t.Errorf("sent = %d, want 1", got)
			}
			if sess.closed() {
				t.Error("dropping a packet ended the session")
			}
			sess.Close()
			result(t, done)
		})
	}
}

// TestH3IdleSessionSettings covers the HTTP/3 half of MASQUE-14: QUIC
// keep-alives hold an idle session open, and the idle timeout ends a
// session whose provider has gone silent. HTTP/2 is covered by
// TestH2PingsKeepStreamAlive and TestH2SilentPeerFailsStream.
func TestH3IdleSessionSettings(t *testing.T) {
	c := h3QUICConfig()
	if c.MaxIdleTimeout <= 0 {
		t.Fatalf("MaxIdleTimeout = %v, want a bound so a silent provider ends the session", c.MaxIdleTimeout)
	}
	if c.KeepAlivePeriod <= 0 || c.KeepAlivePeriod >= c.MaxIdleTimeout {
		t.Errorf("KeepAlivePeriod = %v, want more often than the %v idle timeout", c.KeepAlivePeriod, c.MaxIdleTimeout)
	}
	if !c.EnableDatagrams {
		t.Error("EnableDatagrams is off; CONNECT-IP over HTTP/3 needs HTTP Datagrams")
	}
}
