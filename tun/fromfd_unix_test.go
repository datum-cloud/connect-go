// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package tun_test

import (
	"os"
	"syscall"
	"testing"

	"go.datum.net/connect-go/tun"
)

// TestFromFDNotTUN checks that FromFD refuses a descriptor that isn't a TUN
// device. It needs no privileges.
func TestFromFDNotTUN(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	// FromFD takes ownership of the descriptor, so hand it a copy.
	fd, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	dev, err := tun.FromFD(fd, 1280)
	if err == nil {
		dev.Close()
		t.Fatal("FromFD on a pipe succeeded")
	}
}
