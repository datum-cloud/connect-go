// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"io"
	"log/slog"
	"testing"

	"go.datum.net/connect-go"
)

// nopReporter satisfies connect.Reporter for tests that never get a tunnel
// up.
type nopReporter struct{}

func (nopReporter) Up(connect.Network, connect.Path) {}
func (nopReporter) Sent(int)                         {}
func (nopReporter) Received(int)                     {}
func (nopReporter) Dropped()                         {}
func (nopReporter) Logger() *slog.Logger             { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestDriverNeedsBearerToken(t *testing.T) {
	d, err := New(Config{Authority: "192.0.2.10", VPC: "ns/net"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cred := range []connect.Credential{connect.KeyPair{}, connect.BearerToken(""), nil} {
		if err := d.Run(t.Context(), nil, cred, nopReporter{}); err == nil {
			t.Errorf("Run accepted credential %#v", cred)
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	if _, err := New(Config{VPC: "ns/net"}); err == nil {
		t.Error("a config without an authority was accepted")
	}
}
