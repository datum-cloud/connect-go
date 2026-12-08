// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package tun

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestPollableFileTakesReadDeadline checks what FromFD relies on for a
// client to end its read of the device: the wrapped descriptor is
// non-blocking, and a read deadline in the past ends a Read blocked on it.
// FromFD itself refuses a descriptor that isn't a TUN device, so the test
// wraps one end of a socket pair with the helper FromFD uses.
func TestPollableFileTakesReadDeadline(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[1])
	if nonblocking(t, fds[0]) {
		t.Fatal("the socket starts non-blocking; the test proves nothing")
	}

	f, err := pollableFile(fds[0])
	if err != nil {
		syscall.Close(fds[0])
		t.Fatal(err)
	}
	defer f.Close()
	if !nonblocking(t, fds[0]) {
		t.Fatal("the wrapped descriptor is blocking, want non-blocking")
	}

	readDone := make(chan error, 1)
	go func() {
		_, err := f.Read(make([]byte, 64))
		readDone <- err
	}()
	// Let the Read block on the empty socket before ending it.
	select {
	case err := <-readDone:
		t.Fatalf("Read on an empty socket returned %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := f.SetReadDeadline(time.Unix(1, 0)); err != nil {
		t.Fatalf("SetReadDeadline = %v, want a file that takes deadlines", err)
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked Read = %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a read deadline in the past didn't end the blocked Read")
	}
}

// nonblocking reports whether fd's O_NONBLOCK flag is set.
func nonblocking(t *testing.T, fd int) bool {
	t.Helper()
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return flags&unix.O_NONBLOCK != 0
}
