// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package wintundev

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"go.datum.net/connect-go/internal/wintundev/wintundevtest"
)

// TestEndedReadLeavesSpareEventReset ends a waiting ReadContext and checks
// that the cancel event it kept for the next read is not signaled, so the
// next read waits instead of waking on the last one's ended ctx.
func TestEndedReadLeavesSpareEventReset(t *testing.T) {
	ring := wintundevtest.New(t)
	dev := New(nil, ring, "wintun0", 0)
	t.Cleanup(func() { dev.Close() })

	for range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := dev.ReadContext(ctx, [][]byte{make([]byte, 1500)}, make([]int, 1), 0)
			done <- err
		}()
		time.Sleep(20 * time.Millisecond) // let it wait
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("ReadContext = %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("ReadContext didn't return once ctx ended")
		}
		h := windows.Handle(dev.spare.Load())
		if h == 0 {
			t.Fatal("no spare cancel event kept")
		}
		ev, err := windows.WaitForSingleObject(h, 0)
		if err != nil {
			t.Fatal(err)
		}
		if ev != uint32(windows.WAIT_TIMEOUT) {
			t.Fatalf("the spare cancel event is signaled (wait = %#x)", ev)
		}
	}

	dev.Close()
	if dev.spare.Load() != 0 {
		t.Fatal("Close left the spare cancel event open")
	}
}
