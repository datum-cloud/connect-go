// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package packetio_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"go.datum.net/connect-go/packetio"
)

// offset is the room the client keeps in front of each packet.
const offset = 16

// read reads one packet through the client's side of dev.
func read(t *testing.T, dev *packetio.Device) []byte {
	t.Helper()
	bufs := [][]byte{make([]byte, offset+packetio.MaxPacketSize)}
	sizes := []int{0}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	n, err := dev.ReadContext(ctx, bufs, sizes, offset)
	if err != nil || n != 1 {
		t.Fatalf("ReadContext = %d, %v", n, err)
	}
	return bufs[0][offset : offset+sizes[0]]
}

// write delivers pkt through the client's side of dev.
func write(t *testing.T, dev *packetio.Device, pkt []byte) {
	t.Helper()
	buf := append(make([]byte, offset), pkt...)
	if n, err := dev.Write([][]byte{buf}, offset); err != nil || n != 1 {
		t.Fatalf("Write = %d, %v", n, err)
	}
}

// within fails the test unless f returns within 2 s, and returns its error.
func within(t *testing.T, what string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatalf("%s didn't return", what)
		return nil
	}
}

func TestSendPacketCopiesThePacket(t *testing.T) {
	dev := packetio.New()
	pkt := []byte{0x60, 1, 2, 3}
	if err := dev.SendPacket(t.Context(), pkt); err != nil {
		t.Fatal(err)
	}
	pkt[1] = 99 // the caller reuses its buffer
	if got := read(t, dev); !bytes.Equal(got, []byte{0x60, 1, 2, 3}) {
		t.Errorf("client read %v, want the packet as sent", got)
	}
}

func TestReceivePacketReturnsACallerOwnedSlice(t *testing.T) {
	dev := packetio.New()
	buf := append(make([]byte, offset), 0x60, 1, 2)
	if _, err := dev.Write([][]byte{buf}, offset); err != nil {
		t.Fatal(err)
	}
	buf[offset+1] = 99 // the client reuses its buffer
	got, err := dev.ReceivePacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x60, 1, 2}) {
		t.Errorf("ReceivePacket = %v, want the packet as written", got)
	}
}

func TestSendPacketRejectsBadSizes(t *testing.T) {
	dev := packetio.New()
	for _, n := range []int{0, packetio.MaxPacketSize + 1} {
		if err := dev.SendPacket(t.Context(), make([]byte, n)); err == nil {
			t.Errorf("SendPacket accepted a %d-byte packet", n)
		}
	}
	if err := dev.SendPacket(t.Context(), make([]byte, packetio.MaxPacketSize)); err != nil {
		t.Errorf("SendPacket refused a %d-byte packet: %v", packetio.MaxPacketSize, err)
	}
}

func TestSendPacketBlocksWhenFullUntilCanceled(t *testing.T) {
	dev := packetio.New()
	queued := 0
	for {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		err := dev.SendPacket(ctx, []byte{0x60, byte(queued)})
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		queued++
		if queued > 10000 {
			t.Fatal("SendPacket never blocked")
		}
	}
	// The canceled packet wasn't queued: the client reads exactly the
	// packets that were.
	for i := range queued {
		if got := read(t, dev); got[1] != byte(i) {
			t.Fatalf("packet %d = %v", i, got)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := dev.ReadContext(ctx, [][]byte{make([]byte, 64)}, []int{0}, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ReadContext after the queued packets = %v, want nothing left", err)
	}
}

func TestReceivePacketHonorsContext(t *testing.T) {
	dev := packetio.New()
	ctx, cancel := context.WithCancel(t.Context())
	go func() { time.Sleep(10 * time.Millisecond); cancel() }()
	if _, err := dev.ReceivePacket(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReceivePacket = %v, want context.Canceled", err)
	}
	// A canceled call takes nothing.
	write(t, dev, []byte{0x60, 7})
	if _, err := dev.ReceivePacket(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReceivePacket with a canceled ctx = %v", err)
	}
	if got, err := dev.ReceivePacket(t.Context()); err != nil || got[1] != 7 {
		t.Errorf("ReceivePacket = %v, %v, want the packet", got, err)
	}
}

func TestReadContextHonorsContextAndTakesNothing(t *testing.T) {
	dev := packetio.New()
	ctx, cancel := context.WithCancel(t.Context())
	err := within(t, "ReadContext", func() error {
		go func() { time.Sleep(10 * time.Millisecond); cancel() }()
		_, err := dev.ReadContext(ctx, [][]byte{make([]byte, 64)}, []int{0}, 0)
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadContext = %v, want context.Canceled", err)
	}
	if err := dev.SendPacket(t.Context(), []byte{0x60, 5}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dev); got[1] != 5 {
		t.Errorf("next read = %v, want the packet sent after the canceled read", got)
	}
}

// endingCtx passes ReadContext's first check, then reports itself ended,
// with Done already closed: it plays a stop that lands while ReadContext
// waits with a packet ready.
type endingCtx struct {
	context.Context
	checks int
	done   chan struct{}
}

func (c *endingCtx) Done() <-chan struct{} { return c.done }

func (c *endingCtx) Err() error {
	c.checks++
	if c.checks == 1 {
		return nil
	}
	return context.Canceled
}

func TestCanceledReadKeepsThePacket(t *testing.T) {
	dev := packetio.New()
	bufs, sizes := [][]byte{make([]byte, 64)}, []int{0}
	// select picks either ready case at random; whichever it picks, the
	// canceled read must leave the packet for the next one.
	for i := range 100 {
		if err := dev.SendPacket(t.Context(), []byte{0x60, byte(i)}); err != nil {
			t.Fatal(err)
		}
		ctx := &endingCtx{Context: t.Context(), done: make(chan struct{})}
		close(ctx.done)
		if _, err := dev.ReadContext(ctx, bufs, sizes, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled ReadContext = %v", err)
		}
		if got := read(t, dev); got[1] != byte(i) {
			t.Fatalf("next read = %v, want packet %d", got, i)
		}
	}
}

func TestReadSkipsAPacketThatDoesNotFit(t *testing.T) {
	dev := packetio.New()
	if err := dev.SendPacket(t.Context(), make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if err := dev.SendPacket(t.Context(), []byte{0x60, 8}); err != nil {
		t.Fatal(err)
	}
	bufs, sizes := [][]byte{make([]byte, offset+50)}, []int{0}
	if n, err := dev.Read(bufs, sizes, offset); err != nil || n != 1 || bufs[0][offset+1] != 8 {
		t.Errorf("Read = %d, %v, %v; want the packet that fits", n, err, bufs[0][offset:offset+sizes[0]])
	}
}

func TestWriteNeverBlocks(t *testing.T) {
	dev := packetio.New()
	err := within(t, "Write", func() error {
		for i := range 1000 {
			buf := append(make([]byte, offset), 0x60, byte(i))
			if _, err := dev.Write([][]byte{buf}, offset); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The oldest packets stay; the overflow was dropped.
	if got, err := dev.ReceivePacket(t.Context()); err != nil || got[1] != 0 {
		t.Errorf("first ReceivePacket = %v, %v, want the first packet written", got, err)
	}
}

func TestCloseUnblocksEveryCall(t *testing.T) {
	dev := packetio.New()
	for range 256 { // fill the queue so SendPacket blocks
		if err := dev.SendPacket(t.Context(), []byte{0x60}); err != nil {
			t.Fatal(err)
		}
	}
	errs := make(chan error, 3)
	go func() { errs <- dev.SendPacket(context.Background(), []byte{0x60}) }()
	go func() { _, err := dev.ReceivePacket(context.Background()); errs <- err }()
	empty := packetio.New()
	go func() { _, err := empty.Read([][]byte{make([]byte, 64)}, []int{0}, 0); errs <- err }()
	time.Sleep(20 * time.Millisecond)
	dev.Close()
	empty.Close()
	for range 3 {
		select {
		case err := <-errs:
			if !errors.Is(err, os.ErrClosed) {
				t.Errorf("blocked call = %v, want os.ErrClosed", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Close didn't unblock a call")
		}
	}
}

func TestClosedDeviceFailsEveryCall(t *testing.T) {
	dev := packetio.New()
	if err := dev.SendPacket(t.Context(), []byte{0x60}); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Errorf("second Close = %v", err)
	}
	if err := dev.SendPacket(t.Context(), []byte{0x60}); !errors.Is(err, os.ErrClosed) {
		t.Errorf("SendPacket = %v", err)
	}
	if _, err := dev.ReceivePacket(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("ReceivePacket = %v", err)
	}
	if _, err := dev.Read([][]byte{make([]byte, 64)}, []int{0}, 0); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Read = %v, want os.ErrClosed even with a packet queued", err)
	}
	if _, err := dev.Write([][]byte{make([]byte, 64)}, 0); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write = %v", err)
	}
}

func TestDeviceHasNoInterface(t *testing.T) {
	dev := packetio.New()
	if _, err := dev.Name(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Name = %v, want errors.ErrUnsupported", err)
	}
	if dev.File() != nil || dev.Events() != nil || dev.BatchSize() != 1 {
		t.Error("a packet I/O device reports a file, events or a batch size other than 1")
	}
	if mtu, err := dev.MTU(); err != nil || mtu != packetio.MaxPacketSize {
		t.Errorf("MTU = %d, %v", mtu, err)
	}
}
