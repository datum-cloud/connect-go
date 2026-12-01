// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package tun_test

import (
	"errors"
	"testing"

	"go.datum.net/connect-go/tun"
)

func TestFromFDUnsupported(t *testing.T) {
	dev, err := tun.FromFD(3, 1280)
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("FromFD error = %v, want one wrapping errors.ErrUnsupported", err)
	}
	if dev != nil {
		t.Fatalf("FromFD returned a device: %v", dev)
	}
}
