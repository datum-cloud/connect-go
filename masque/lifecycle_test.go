// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	connect "go.datum.net/connect-go/internal/core"
	"go.datum.net/connect-go/packetio"
)

// waitFor polls cond until it holds, failing the test after 5 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// result waits for Run's result.
func result(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return")
		return nil
	}
}

// currentPump is the driver's pump, or nil.
func (d *driver) currentPump() *devicePump {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pump
}

func (s *script) dialed() []HTTP {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]HTTP(nil), s.calls...)
}

func TestPacketsReadBetweenRunsReachNextRun(t *testing.T) {
	first, second := newFakeSession(HTTPH3), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(first, nil), returns(second, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := newFakeDevice(), newRecorder()

	done := runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	first.Close()
	if err := result(t, done); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("first Run = %v, want the session's end", err)
	}

	// No Run is reading now; the pump holds the packet.
	dev.send(packet("fd00:0:1::1", 9))
	waitFor(t, "the pump to read the packet", func() bool { return len(d.currentPump().packets) == 1 })

	runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	if got := second.sent(t); got[40] != 9 {
		t.Errorf("second session got %v, want the packet read between Runs", got)
	}
}

// writeFails is a session that is up but can't send.
type writeFails struct{ *fakeSession }

func (writeFails) WritePacket([]byte) (bool, []byte, error) {
	return false, nil, errors.New("stream reset")
}

func TestUnsentPacketGoesToNextRun(t *testing.T) {
	broken, good := writeFails{newFakeSession(HTTPH3)}, newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(broken, nil), returns(good, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := newFakeDevice(), newRecorder()

	done := runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	dev.send(packet("fd00:0:1::1", 4))
	if err := result(t, done); err == nil {
		t.Fatal("Run returned nil after a write failed")
	}

	runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	if got := good.sent(t); got[40] != 4 {
		t.Errorf("next session got %v, want the packet the failed write kept", got)
	}
}

func TestDeviceFailureEndsRun(t *testing.T) {
	sess := newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(sess, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := newFakeDevice(), newRecorder()

	done := runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	dev.Close()
	if err := result(t, done); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Run = %v, want the device's error", err)
	}
	if !sess.closed() {
		t.Error("the session is still open after Run returned")
	}
}

// valueDevice is a Device whose dynamic value isn't comparable: == on two
// of them panics.
type valueDevice struct {
	*fakeDevice
	tags []string
}

func TestNonComparableDeviceIsANewDeviceEachRun(t *testing.T) {
	first, second := newFakeSession(HTTPH3), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(first, nil), returns(second, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := valueDevice{fakeDevice: newFakeDevice(), tags: []string{"a"}}, newRecorder()

	done := runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	old := d.currentPump()
	first.Close()
	result(t, done)

	// The second Run compares dev with the first Run's device.
	done = runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	if d.currentPump() == old {
		t.Error("a non-comparable device kept its pump; it can't be told apart from another")
	}
	select {
	case <-old.stopped:
	default:
		t.Error("the replaced pump wasn't stopped")
	}
	second.Close()
	result(t, done)
}

// TestReleaseStopsPumpAndKeepsDriver checks what the Client relies on when
// its Run returns: Release stops the device reader, leaves the device open,
// and a later Run starts a new reader on the same driver.
func TestReleaseStopsPumpAndKeepsDriver(t *testing.T) {
	first, second := newFakeSession(HTTPH3), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(first, nil), returns(second, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := newFakeDevice(), newRecorder()

	ctx, cancel := context.WithCancel(t.Context())
	done := runDriver(ctx, d, dev, rec)
	rec.waitUp(t)
	old := d.currentPump()
	cancel()
	result(t, done)

	d.Release()
	if d.currentPump() != nil {
		t.Error("Release kept the pump")
	}
	select {
	case <-old.stopped:
	default:
		t.Error("Release didn't stop the pump")
	}
	select {
	case <-dev.closed:
		t.Fatal("Release closed the device")
	default:
	}
	// The stopped reader is still in a Read; the packet ends it, and the
	// stopped pump hands nothing over.
	dev.send(packet("fd00:0:1::1", 1))
	select {
	case <-old.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the released pump's reader didn't exit after its Read returned")
	}

	done = runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	if p := d.currentPump(); p == nil || p == old {
		t.Error("Run after Release didn't start a new reader")
	}
	dev.send(packet("fd00:0:1::1", 2))
	if got := second.sent(t); got[40] != 2 {
		t.Errorf("session after Release got %v, want the new packet", got)
	}
	second.Close()
	result(t, done)
}

func TestCloseStopsPumpBlockedOnFullQueue(t *testing.T) {
	d := newTestDriver(t, Config{}, &script{})
	dev := newFakeDevice()
	p, err := d.pumpFor(dev)
	if err != nil {
		t.Fatal(err)
	}
	// Fill the queue and one more, which the pump then holds.
	go func() {
		for i := range pumpQueue + 2 {
			select {
			case dev.fromHost <- packet("fd00:0:1::1", byte(i)):
			case <-dev.closed:
				return
			}
		}
	}()
	waitFor(t, "a full pump queue", func() bool { return len(p.packets) == pumpQueue })

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump goroutine is still running after Close")
	}
	if d.currentPump() != nil {
		t.Error("Close kept the pump")
	}
	dev.Close()
}

func TestCloseStopsPumpOnceDeviceCloses(t *testing.T) {
	d := newTestDriver(t, Config{}, &script{})
	dev := newFakeDevice()
	p, err := d.pumpFor(dev)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	// The pump is in a Read that only closing the device ends.
	dev.Close()
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump goroutine is still running after Close and the device closed")
	}
}

func TestCloseReleasesContextReaderWithoutClosingDevice(t *testing.T) {
	sess := newFakeSession(HTTPH3)
	d := newTestDriver(t, Config{}, &script{steps: []func(HTTP) (Session, error){returns(sess, nil)}})
	dev, rec := packetio.New(), newRecorder()
	defer dev.Close()

	ctx, cancel := context.WithCancel(t.Context())
	done := runDriver(ctx, d, dev, rec)
	rec.waitUp(t)
	p := d.currentPump()
	cancel()
	result(t, done)
	d.Close()
	// The pump is in a device read that nothing but Close ends.
	select {
	case <-p.exited:
	case <-time.After(time.Second):
		t.Fatal("the pump is still reading the device after Close")
	}
	if p.failed() {
		t.Errorf("stopping the pump marked the device failed: %v", p.err)
	}

	// The device is open, and the next packet waits for the next reader.
	if err := dev.SendPacket(t.Context(), packet("fd00:0:1::1", 3)); err != nil {
		t.Fatalf("SendPacket after Close = %v", err)
	}
	bufs, sizes := [][]byte{make([]byte, deviceOffset+maxPacket)}, []int{0}
	rctx, rcancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer rcancel()
	if n, err := dev.ReadContext(rctx, bufs, sizes, deviceOffset); err != nil || n != 1 || bufs[0][deviceOffset+40] != 3 {
		t.Errorf("next read = %d, %v; want the packet sent after Close", n, err)
	}
}

// lateDevice is a fakeDevice with a ReadContext that, once ctx ends,
// returns the packet in late instead of ctx's error, the first time: a
// packet the Read took as it was interrupted.
type lateDevice struct {
	*fakeDevice
	late atomic.Pointer[[]byte]
}

func (d *lateDevice) ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-d.fromHost:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-ctx.Done():
		if p := d.late.Swap(nil); p != nil {
			sizes[0] = copy(bufs[0][offset:], *p)
			return 1, nil
		}
		return 0, ctx.Err()
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

// TestPacketReadAtReleaseGoesToNextRun stops a client whose device Read
// returns a packet as Release interrupts it. The packet must not be
// dropped: the next Run on the same device sends it first.
func TestPacketReadAtReleaseGoesToNextRun(t *testing.T) {
	first, second := newFakeSession(HTTPH3), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(first, nil), returns(second, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := &lateDevice{fakeDevice: newFakeDevice()}, newRecorder()
	late := packet("fd00:0:1::1", 9)
	dev.late.Store(&late)

	ctx, cancel := context.WithCancel(t.Context())
	done := runDriver(ctx, d, dev, rec)
	rec.waitUp(t)
	cancel()
	result(t, done)
	d.Release()
	if dev.late.Load() != nil {
		t.Fatal("Release didn't interrupt the Read")
	}

	done = runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	if got := second.sent(t); got[40] != 9 {
		t.Errorf("next session got %v, want the packet read at Release", got)
	}
	second.Close()
	result(t, done)
}

// TestPacketReadAtReleaseNotGivenToOtherDevice checks that a packet read
// from one device as Release interrupted it isn't sent for another device.
func TestPacketReadAtReleaseNotGivenToOtherDevice(t *testing.T) {
	first, second := newFakeSession(HTTPH3), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(first, nil), returns(second, nil)}}
	d := newTestDriver(t, Config{}, s)
	dev, rec := &lateDevice{fakeDevice: newFakeDevice()}, newRecorder()
	late := packet("fd00:0:1::1", 9)
	dev.late.Store(&late)

	ctx, cancel := context.WithCancel(t.Context())
	done := runDriver(ctx, d, dev, rec)
	rec.waitUp(t)
	cancel()
	result(t, done)
	d.Release()

	other := newFakeDevice()
	done = runDriver(t.Context(), d, other, rec)
	rec.waitUp(t)
	other.send(packet("fd00:0:1::1", 2))
	if got := second.sent(t); got[40] != 2 {
		t.Errorf("session for another device got %v, want only that device's packet", got)
	}
	second.Close()
	result(t, done)
}

// burstDevice reads a packet on every Read, and fails, with one more
// packet, after n of them.
type burstDevice struct {
	*fakeDevice
	reads atomic.Int32
	n     int32
}

func (d *burstDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	sizes[0] = copy(bufs[0][offset:], packet("fd00:0:1::1", 0))
	if d.reads.Add(1) > d.n {
		return 1, io.EOF
	}
	return 1, nil
}

func TestPumpExitsWhenDeviceFailsWithQueueFull(t *testing.T) {
	dev := &burstDevice{fakeDevice: newFakeDevice(), n: pumpQueue}
	p := newDevicePump(dev, nil)
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump didn't exit after the device failed with its queue full")
	}
	if !p.failed() || !errors.Is(p.err, io.EOF) {
		t.Errorf("pump failed=%v err=%v, want the device's error", p.failed(), p.err)
	}
}

func TestRunAfterClose(t *testing.T) {
	s := &script{}
	d := newTestDriver(t, Config{}, s)
	d.Close()
	if err := d.Run(t.Context(), newFakeDevice(), connect.BearerToken("t"), "", newRecorder()); !errors.Is(err, errDriverClosed) {
		t.Errorf("Run after Close = %v, want errDriverClosed", err)
	}
	if s.count() != 0 {
		t.Error("Run dialed after Close")
	}
}

func TestCloseEndsRun(t *testing.T) {
	sess := newFakeSession(HTTPH3)
	d := newTestDriver(t, Config{}, &script{steps: []func(HTTP) (Session, error){returns(sess, nil)}})
	rec := newRecorder()
	done := runDriver(t.Context(), d, newFakeDevice(), rec)
	rec.waitUp(t)
	d.Close()
	if err := result(t, done); !errors.Is(err, errDriverClosed) {
		t.Errorf("Run = %v, want errDriverClosed", err)
	}
}

// floodSession delivers a packet on every read and accepts every write
// until it is closed.
type floodSession struct{ *fakeSession }

func (s floodSession) ReadPacket(b []byte) (int, error) {
	if s.closed() {
		return 0, net.ErrClosed
	}
	return copy(b, packet("fd20:0:ff::10", 1)), nil
}

func (s floodSession) WritePacket([]byte) (bool, []byte, error) {
	if s.closed() {
		return false, nil, net.ErrClosed
	}
	return true, nil, nil
}

// sinkDevice reads a packet whenever asked and discards what it is given.
type sinkDevice struct{ *fakeDevice }

func (sinkDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	sizes[0] = copy(bufs[0][offset:], packet("fd00:0:1::1", 0))
	return 1, nil
}

func (sinkDevice) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

// countingReporter counts every call.
type countingReporter struct {
	calls atomic.Int64
	up    chan struct{}
}

func (r *countingReporter) Up(connect.Network, connect.Path) {
	r.calls.Add(1)
	close(r.up)
}
func (r *countingReporter) Sent(int)     { r.calls.Add(1) }
func (r *countingReporter) Received(int) { r.calls.Add(1) }
func (r *countingReporter) Dropped()     { r.calls.Add(1) }
func (r *countingReporter) Logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNoReporterCallsAfterRunReturns(t *testing.T) {
	for range 20 {
		sess := floodSession{newFakeSession(HTTPH3)}
		d := newTestDriver(t, Config{}, &script{steps: []func(HTTP) (Session, error){returns(sess, nil)}})
		rep := &countingReporter{up: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		done := runDriver(ctx, d, sinkDevice{newFakeDevice()}, rep)
		<-rep.up
		time.Sleep(time.Millisecond) // traffic flows both ways
		cancel()
		result(t, done)
		at := rep.calls.Load()
		time.Sleep(5 * time.Millisecond)
		if after := rep.calls.Load(); after != at {
			t.Fatalf("%d Reporter calls after Run returned", after-at)
		}
		d.Close()
	}
}

func TestMoveBackRefusedCredentialEndsRun(t *testing.T) {
	refused := &StatusError{HTTP: HTTPH3, Code: http.StatusForbidden}
	tests := []struct {
		name    string
		endsH2  bool
		wantH2  bool // the HTTP/2 end is wrapped too
		refusal *StatusError
	}{
		{name: "HTTP/2 still up", refusal: refused},
		{name: "provider ended HTTP/2", endsH2: true, wantH2: true, refusal: &StatusError{HTTP: HTTPH3, Code: http.StatusUnauthorized}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h2 := newFakeSession(HTTPH2)
			s := &script{steps: []func(HTTP) (Session, error){
				returns(nil, errUDPBlocked),
				returns(h2, nil),
				func(HTTP) (Session, error) {
					if tt.endsH2 {
						h2.Close()
						time.Sleep(50 * time.Millisecond) // the end reaches Run first
					}
					return nil, tt.refusal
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
			if se, ok := errors.AsType[*StatusError](err); !ok || se.Code != tt.refusal.Code {
				t.Errorf("Run = %v, want it to wrap the %d", err, tt.refusal.Code)
			}
			if got := errors.Is(err, net.ErrClosed); got != tt.wantH2 {
				t.Errorf("Run = %v; wraps the HTTP/2 end: %v, want %v", err, got, tt.wantH2)
			}
			if w := d.nextH3Wait(); w != 5*time.Millisecond {
				t.Errorf("retry wait = %v; a refused credential isn't an HTTP/3 failure", w)
			}
		})
	}
}

func TestReconnectSkipsHTTP3WhileItBacksOff(t *testing.T) {
	first, second := newFakeSession(HTTPH2), newFakeSession(HTTPH2)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(first, nil),
		returns(second, nil),
	}}
	d := newTestDriver(t, Config{H3Retry: time.Hour}, s)
	dev, rec := newFakeDevice(), newRecorder()

	done := runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	first.Close()
	result(t, done)

	runDriver(t.Context(), d, dev, rec)
	if p := rec.waitUp(t); p.Transport != "h2" || !p.Fallback {
		t.Errorf("Up after the reconnect = %+v, want h2 fallback", p)
	}
	if got, want := s.dialed(), []HTTP{HTTPH3, HTTPH2, HTTPH2}; !slices.Equal(got, want) {
		t.Errorf("dialed %v, want %v: the reconnect must not retry HTTP/3 inside its backoff", got, want)
	}
}

func TestHTTP3SessionEndsSkip(t *testing.T) {
	h2, h3, again := newFakeSession(HTTPH2), newFakeSession(HTTPH3), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(h2, nil),
		returns(h3, nil), // the move back
		returns(again, nil),
	}}
	d := newTestDriver(t, Config{H3Retry: 10 * time.Millisecond}, s)
	dev, rec := newFakeDevice(), newRecorder()

	done := runDriver(t.Context(), d, dev, rec)
	rec.waitUp(t)
	if p := rec.waitUp(t); p.Transport != "h3" {
		t.Fatalf("second Up = %+v, want the move back", p)
	}
	h3.Close()
	result(t, done)

	runDriver(t.Context(), d, dev, rec)
	if p := rec.waitUp(t); p.Transport != "h3" || p.Fallback {
		t.Errorf("Up after the reconnect = %+v, want h3", p)
	}
	if got, want := s.dialed(), []HTTP{HTTPH3, HTTPH2, HTTPH3, HTTPH3}; !slices.Equal(got, want) {
		t.Errorf("dialed %v, want %v", got, want)
	}
}

func TestHTTP2EndsDuringMoveBackDial(t *testing.T) {
	h2 := newFakeSession(HTTPH2)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(h2, nil),
		// The move back hangs: past the script's end, dials block.
	}}
	d := newTestDriver(t, Config{H3Retry: 5 * time.Millisecond}, s)
	d.handoff = 20 * time.Millisecond
	rec := newRecorder()
	done := runDriver(t.Context(), d, newFakeDevice(), rec)
	rec.waitUp(t)
	waitFor(t, "the move-back dial", func() bool { return s.count() == 3 })

	start := time.Now()
	h2.Close() // for a reason unrelated to the move
	err := result(t, done)
	if !errors.Is(err, net.ErrClosed) {
		t.Errorf("Run = %v, want the HTTP/2 session's end", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("Run took %v to return; it waited out the dial", took)
	}
}
