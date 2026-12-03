// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"crypto/tls"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	connect "go.datum.net/connect-go/internal/core"
)

func TestConfigDefaults(t *testing.T) {
	tests := []struct {
		authority, endpoint, serverName   string
		wantEndpoint, wantServer, wantURL string
	}{
		{"192.0.2.10", "", "", "192.0.2.10:443", "192.0.2.10", "https://192.0.2.10/.well-known/masque/ip/*/*/"},
		{"masque.example.com", "", "", "masque.example.com:443", "masque.example.com", "https://masque.example.com/.well-known/masque/ip/*/*/"},
		{"masque.example.com:8443", "", "", "masque.example.com:8443", "masque.example.com", "https://masque.example.com:8443/.well-known/masque/ip/*/*/"},
		{"192.0.2.10", "[2001:db8::10]:443", "provider.internal", "[2001:db8::10]:443", "provider.internal", "https://192.0.2.10/.well-known/masque/ip/*/*/"},
	}
	for _, tt := range tests {
		cfg, err := Config{
			Authority: tt.authority, Endpoint: tt.endpoint, ServerName: tt.serverName, VPC: "ns/net",
		}.withDefaults()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Endpoint != tt.wantEndpoint || cfg.ServerName != tt.wantServer || cfg.requestURL() != tt.wantURL {
			t.Errorf("%s: endpoint %s, server name %s, URL %s; want %s, %s, %s", tt.authority,
				cfg.Endpoint, cfg.ServerName, cfg.requestURL(), tt.wantEndpoint, tt.wantServer, tt.wantURL)
		}
	}
}

// invalidConfigs are configurations that creating a client must reject.
var invalidConfigs = []struct {
	name string
	cfg  Config
}{
	{"missing authority", Config{VPC: "ns/net"}},
	{"authority with a scheme", Config{Authority: "https://masque.example.com", VPC: "ns/net"}},
	{"authority with a path", Config{Authority: "masque.example.com/ip", VPC: "ns/net"}},
	{"authority with user info", Config{Authority: "user@masque.example.com", VPC: "ns/net"}},
	{"authority with whitespace", Config{Authority: "masque example.com", VPC: "ns/net"}},
	{"missing VPC", Config{Authority: "masque.example.com"}},
	{"VPC without a slash", Config{Authority: "masque.example.com", VPC: "no-slash"}},
	{"VPC without a namespace", Config{Authority: "masque.example.com", VPC: "/net"}},
	{"VPC without a name", Config{Authority: "masque.example.com", VPC: "ns/"}},
	{"VPC with three parts", Config{Authority: "masque.example.com", VPC: "a/b/c"}},
	{"VPC with whitespace", Config{Authority: "masque.example.com", VPC: "ns/my net"}},
	{"authority with an empty port", Config{Authority: "masque.example.com:", VPC: "ns/net"}},
	{"IPv6 authority with an empty port", Config{Authority: "[2001:db8::10]:", VPC: "ns/net"}},
	{"authority with port 0", Config{Authority: "masque.example.com:0", VPC: "ns/net"}},
	{"authority with a port out of range", Config{Authority: "masque.example.com:99999", VPC: "ns/net"}},
	{"VPC with a control character", Config{Authority: "masque.example.com", VPC: "ns/n\x00et"}},
	{"endpoint without a port", Config{Authority: "masque.example.com", VPC: "ns/net", Endpoint: "192.0.2.10"}},
	{"endpoint with a named port", Config{Authority: "masque.example.com", VPC: "ns/net", Endpoint: "192.0.2.10:abc"}},
	{"unknown transport", Config{Authority: "masque.example.com", VPC: "ns/net", Transport: "h4"}},
}

func TestConfigInvalid(t *testing.T) {
	for _, tt := range invalidConfigs {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.cfg.withDefaults(); !errors.Is(err, connect.ErrInvalidConfig) {
				t.Errorf("withDefaults: err = %v, want ErrInvalidConfig", err)
			}
			if _, err := newDriver(tt.cfg); !errors.Is(err, connect.ErrInvalidConfig) {
				t.Errorf("newDriver: err = %v, want ErrInvalidConfig", err)
			}
			if _, err := Dial(t.Context(), tt.cfg, TransportH2, "t"); !errors.Is(err, connect.ErrInvalidConfig) {
				t.Errorf("Dial: err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestConfigValid(t *testing.T) {
	for _, cfg := range []Config{
		{Authority: "masque.example.com", VPC: "ns/net"},
		{Authority: "masque.example.com:8443", VPC: "ns/net", Transport: TransportH2},
		{Authority: "[2001:db8::10]:443", VPC: "ns/net", Endpoint: "[2001:db8::10]:443"},
		{Authority: "[2001:db8::10]", VPC: "ns/net"},
		{Authority: "192.0.2.10", VPC: "ns/net", Transport: TransportH3, H3Retry: -1},
	} {
		if _, err := cfg.withDefaults(); err != nil {
			t.Errorf("%+v: %v", cfg, err)
		}
	}
}

func TestTLSConfigDefaults(t *testing.T) {
	cfg, err := Config{Authority: "masque.example.com", VPC: "ns/net"}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	for _, alpn := range []string{"h3", "h2"} {
		tc := cfg.tlsConfig(alpn)
		if tc.MinVersion < tls.VersionTLS13 {
			t.Errorf("%s: MinVersion = %#x, want TLS 1.3 or later", alpn, tc.MinVersion)
		}
		if tc.InsecureSkipVerify {
			t.Errorf("%s: a default Config skips certificate verification", alpn)
		}
		if tc.ServerName != "masque.example.com" {
			t.Errorf("%s: ServerName = %q, want the authority's host", alpn, tc.ServerName)
		}
	}
}

func TestInsecureSkipVerifyForTesting(t *testing.T) {
	base := Config{Authority: "masque.example.com", VPC: "ns/net"}
	insecure, err := base.InsecureSkipVerifyForTesting().withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if tc := insecure.tlsConfig("h2"); !tc.InsecureSkipVerify || tc.MinVersion < tls.VersionTLS13 {
		t.Errorf("opted-in TLS config: InsecureSkipVerify %v, MinVersion %#x; want true and TLS 1.3",
			tc.InsecureSkipVerify, tc.MinVersion)
	}
	if base.insecureSkipVerify {
		t.Error("InsecureSkipVerifyForTesting changed the Config it was called on")
	}
}

// TestConfigHasNoVerificationField checks that no exported field can turn
// certificate verification off: only InsecureSkipVerifyForTesting does.
func TestConfigHasNoVerificationField(t *testing.T) {
	typ := reflect.TypeFor[Config]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name := strings.ToLower(f.Name)
		if f.Type.Kind() == reflect.Bool || strings.Contains(name, "insecure") || strings.Contains(name, "verify") {
			t.Errorf("Config.%s (%s) is exported; verification must stay behind InsecureSkipVerifyForTesting", f.Name, f.Type)
		}
	}
}

func TestConfigAssignmentPrefixes(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:1::/64")
	input := []netip.Prefix{prefix}
	cfg, err := (Config{Authority: "example.com", VPC: "ns/net", AssignmentPolicy: &AssignmentPolicy{AllowedPrefixes: input}}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	input[0] = netip.MustParsePrefix("2001:db8:2::/64")
	if got := cfg.AssignmentPolicy.AllowedPrefixes[0]; got != prefix {
		t.Errorf("configured prefix changed to %s, want %s", got, prefix)
	}
	if _, err := newDriver(Config{Authority: "example.com", VPC: "ns/net", AssignmentPolicy: &AssignmentPolicy{}}); !errors.Is(err, connect.ErrInvalidConfig) {
		t.Errorf("newDriver(empty assignment policy) = %v, want ErrInvalidConfig", err)
	}

	badPrefixes := []netip.Prefix{
		{},
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
		netip.MustParsePrefix("2001:db8:1::1/64"),
	}
	for _, bad := range badPrefixes {
		t.Run(bad.String(), func(t *testing.T) {
			cfg := Config{Authority: "example.com", VPC: "ns/net", AssignmentPolicy: &AssignmentPolicy{AllowedPrefixes: []netip.Prefix{prefix, bad}}}
			if _, err := newDriver(cfg); !errors.Is(err, connect.ErrInvalidConfig) {
				t.Errorf("newDriver(assignment policy entry %s) = %v, want ErrInvalidConfig", bad, err)
			}
		})
	}
}
