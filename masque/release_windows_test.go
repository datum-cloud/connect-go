// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"sync/atomic"
	"testing"
	"time"

	"go.datum.net/connect-go/internal/wintundev"
	"go.datum.net/connect-go/internal/wintundev/wintundevtest"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// recordingAdapter is a fake Wintun adapter that records Close: the device
// is the caller's, and the test fails if the client closes it.
type recordingAdapter struct{ closed atomic.Bool }

func (a *recordingAdapter) LUID() uint64 { return 1 }
func (a *recordingAdapter) Close() error { a.closed.Store(true); return nil }

// awaitRingReply waits for the echo reply seq to reach the host.
func awaitRingReply(t *testing.T, ring *wintundevtest.Ring, seq int) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case pkt := <-ring.Sent():
			if got, ok := masquetest.EchoReply(pkt, 7); ok && got == seq {
				return
			}
		case <-timeout:
			t.Fatalf("no echo reply %d", seq)
		}
	}
}

// TestStoppedRunReleasesWintunRead is TestStoppedRunReleasesDeviceRead for
// the Wintun device tun.Create returns on Windows, over a fake session
// whose read blocks on a real Windows event, as Wintun's does. The stopped
// client must end its blocked Read before Run returns, so the first packet
// the host sends next stays in the ring for the next client.
func TestStoppedRunReleasesWintunRead(t *testing.T) {
	// A reader whose Read isn't ended would hold up Run for a minute,
	// which fails the test instead of falling back to the old behavior.
	defer masque.LengthenReleaseWait(time.Minute)()

	p := masquetest.New(t, masquetest.Options{})
	ring := wintundevtest.New(t)
	adapter := &recordingAdapter{}
	dev := wintundev.New(adapter, ring, "wintun0", masque.InnerMTU)

	first := runClient(t, p, dev)
	src := first.waitUp(t)
	ring.Send(masquetest.EchoRequest(src, workload, 7, 1))
	awaitRingReply(t, ring, 1)
	// The reader is now blocked in Read, waiting for the host. stop fails
	// the test unless Run returns within seconds.
	start := time.Now()
	first.stop(t)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Run took %v to return after cancel", d)
	}

	// No reader is left: this packet waits in the ring for the next client.
	ring.Send(masquetest.EchoRequest(src, workload, 7, 2))
	time.Sleep(100 * time.Millisecond)
	if n := ring.Len(); n != 1 {
		t.Fatalf("the stopped client read the next run's packet (%d left in the ring, want 1)", n)
	}

	second := runClient(t, p, dev)
	second.waitUp(t)
	awaitRingReply(t, ring, 2)
	second.stop(t)
	if adapter.closed.Load() {
		t.Fatal("the client closed the caller's device")
	}
	dev.Close()
}
