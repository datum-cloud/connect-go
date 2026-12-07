// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	connect "go.datum.net/connect-go/internal/core"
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
	d, err := newDriver(Config{Authority: "192.0.2.10", VPC: "ns/net"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cred := range []connect.Credential{connect.BearerToken(""), nil} {
		if err := d.Run(t.Context(), nil, cred, "", nopReporter{}); err == nil {
			t.Errorf("Run accepted credential %#v", cred)
		}
	}
}

func TestNewDriverValidatesConfig(t *testing.T) {
	if _, err := newDriver(Config{VPC: "ns/net"}); !errors.Is(err, connect.ErrInvalidConfig) {
		t.Errorf("a config without an authority: err = %v, want ErrInvalidConfig", err)
	}
}

func TestRegisteredDriverNeedsMASQUEConfig(t *testing.T) {
	d, err := connect.NewDriver(Config{Authority: "192.0.2.10", VPC: "ns/net"})
	if err != nil || d == nil {
		t.Fatalf("NewDriver(masque.Config) = %v, %v", d, err)
	}
	if _, err := connect.NewDriver("not a config"); err == nil {
		t.Error("NewDriver accepted a value that is not a masque.Config")
	}
}
