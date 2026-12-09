// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package wintundev_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/wintundev"
	"go.datum.net/connect-go/internal/wintundev/wintundevtest"
)

type fakeAdapter struct{ closed bool }

func (a *fakeAdapter) LUID() uint64 { return 42 }
func (a *fakeAdapter) Close() error { a.closed = true; return nil }

func newDevice(t *testing.T) (*wintundev.Device, *wintundevtest.Ring) {
	t.Helper()
	ring := wintundevtest.New(t)
	dev := wintundev.New(&fakeAdapter{}, ring, "wintun0", 1280)
	t.Cleanup(func() { dev.Close() })
	return dev, ring
}

type readResult struct {
	pkt []byte
	err error
}

// startRead runs read in a goroutine and returns where its result arrives.
func startRead(read func(bufs [][]byte, sizes []int, offset int) (int, error)) <-chan readResult {
	done := make(chan readResult, 1)
	go func() {
		bufs := [][]byte{make([]byte, 4+1500)}
		sizes := make([]int, 1)
		n, err := read(bufs, sizes, 4)
		var pkt []byte
		if n == 1 {
			pkt = bufs[0][4 : 4+sizes[0]]
		}
		done <- readResult{pkt, err}
	}()
	return done
}

func await(t *testing.T, done <-chan readResult) readResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("the read didn't return")
		return readResult{}
	}
}

// blocked fails the test if done delivers within a short while: the read
// must still be waiting.
func blocked(t *testing.T, done <-chan readResult) {
	t.Helper()
	select {
	case r := <-done:
		t.Fatalf("the read returned (%q, %v) instead of waiting", r.pkt, r.err)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestReadWaitsForPacket(t *testing.T) {
	dev, ring := newDevice(t)
	done := startRead(dev.Read)
	blocked(t, done)
	ring.Send([]byte("one"))
	if r := await(t, done); r.err != nil || string(r.pkt) != "one" {
		t.Fatalf("Read = (%q, %v), want (one, nil)", r.pkt, r.err)
	}
}

// TestReadContextEndsWithoutTakingPacket ends a ReadContext that waits for
// a packet. It must return ctx's error at once and leave the next packet
// in the ring for whoever reads next.
func TestReadContextEndsWithoutTakingPacket(t *testing.T) {
	dev, ring := newDevice(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := startRead(func(b [][]byte, s []int, o int) (int, error) { return dev.ReadContext(ctx, b, s, o) })
	blocked(t, done)
	cancel()
	if r := await(t, done); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("ReadContext = (%q, %v), want context.Canceled", r.pkt, r.err)
	}
	ring.Send([]byte("next"))
	if ring.Len() != 1 {
		t.Fatal("the ended read took the next packet")
	}
}

// TestReadContextEndedCtxTakesNoPacket calls ReadContext with a ctx that
// already ended, while a packet waits: the packet stays in the ring.
func TestReadContextEndedCtxTakesNoPacket(t *testing.T) {
	dev, ring := newDevice(t)
	ring.Send([]byte("waiting"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bufs := [][]byte{make([]byte, 1500)}
	if _, err := dev.ReadContext(ctx, bufs, make([]int, 1), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadContext = %v, want context.Canceled", err)
	}
	if ring.Len() != 1 {
		t.Fatal("ReadContext with an ended ctx took the waiting packet")
	}
}

// TestReadContextStopThenReuse ends a waiting ReadContext and at once
// starts the next one on the same open device, many times over. Each next
// reader must wait, not return on the last reader's ended ctx, and get the
// packet sent after the stop; the stopped reader must not take it.
func TestReadContextStopThenReuse(t *testing.T) {
	dev, ring := newDevice(t)
	for i := range 50 {
		ctx, cancel := context.WithCancel(context.Background())
		done := startRead(func(b [][]byte, s []int, o int) (int, error) { return dev.ReadContext(ctx, b, s, o) })
		if i%10 == 0 {
			blocked(t, done)
		}
		cancel()
		if r := await(t, done); !errors.Is(r.err, context.Canceled) {
			t.Fatalf("round %d: stopped ReadContext = (%q, %v), want context.Canceled", i, r.pkt, r.err)
		}

		next, stopNext := context.WithCancel(context.Background())
		done = startRead(func(b [][]byte, s []int, o int) (int, error) { return dev.ReadContext(next, b, s, o) })
		if i%10 == 0 {
			blocked(t, done)
		}
		ring.Send([]byte{byte(i)})
		r := await(t, done)
		stopNext()
		if r.err != nil || len(r.pkt) != 1 || r.pkt[0] != byte(i) {
			t.Fatalf("round %d: next ReadContext = (%v, %v), want ([%d], nil)", i, r.pkt, r.err, i)
		}
	}
}

func TestCloseEndsRead(t *testing.T) {
	ring := wintundevtest.New(t)
	adapter := &fakeAdapter{}
	dev := wintundev.New(adapter, ring, "wintun0", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	plain := startRead(dev.Read)
	blocked(t, plain)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if r := await(t, plain); !errors.Is(r.err, os.ErrClosed) {
		t.Fatalf("Read after Close = %v, want os.ErrClosed", r.err)
	}
	if r := await(t, startRead(func(b [][]byte, s []int, o int) (int, error) { return dev.ReadContext(ctx, b, s, o) })); !errors.Is(r.err, os.ErrClosed) {
		t.Fatalf("ReadContext after Close = %v, want os.ErrClosed", r.err)
	}
	if !adapter.closed {
		t.Fatal("Close didn't close the adapter")
	}
	if dev.LUID() != 0 {
		t.Fatal("LUID after Close is not 0")
	}
}

func TestWriteAndProperties(t *testing.T) {
	dev, ring := newDevice(t)
	if n, err := dev.Write([][]byte{[]byte("xxxxhello")}, 4); n != 1 || err != nil {
		t.Fatalf("Write = (%d, %v), want (1, nil)", n, err)
	}
	if got := string(<-ring.Sent()); got != "hello" {
		t.Fatalf("sent %q, want hello", got)
	}
	if mtu, _ := dev.MTU(); mtu != 1280 {
		t.Fatalf("MTU = %d, want 1280", mtu)
	}
	if name, _ := dev.Name(); name != "wintun0" {
		t.Fatalf("Name = %q", name)
	}
	if dev.File() != nil || dev.BatchSize() != 1 || dev.LUID() != 42 {
		t.Fatal("File, BatchSize or LUID differ from a Wintun device's")
	}
}
