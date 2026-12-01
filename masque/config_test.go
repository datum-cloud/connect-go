// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import "testing"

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

func TestConfigRequiresAuthorityAndVPC(t *testing.T) {
	if _, err := (Config{Authority: "a", VPC: "no-slash"}).withDefaults(); err == nil {
		t.Error("a VPC without namespace/name was accepted")
	}
	if _, err := (Config{VPC: "ns/net"}).withDefaults(); err == nil {
		t.Error("a config without an authority was accepted")
	}
	if _, err := (Config{Authority: "a", VPC: "ns/net", Transport: "h4"}).withDefaults(); err == nil {
		t.Error("an unknown transport was accepted")
	}
}
