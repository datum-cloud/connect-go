// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/yosida95/uritemplate/v3"
)

// Transport selects how a session reaches the provider.
type Transport string

// Transports a Config can ask for.
const (
	// TransportAuto tries HTTP/3 first and falls back to HTTP/2.
	TransportAuto Transport = "auto"
	// TransportH3 is CONNECT-IP over HTTP/3 with HTTP Datagrams.
	TransportH3 Transport = "h3"
	// TransportH2 is CONNECT-IP over HTTP/2 Extended CONNECT with capsules.
	TransportH2 Transport = "h2"
)

// templatePath is the provider's scope-free URI template path.
const templatePath = "/.well-known/masque/ip/*/*/"

// InnerMTU is the inner packet size every provider path guarantees.
const InnerMTU = 1280

// Config describes how to reach the provider and which VPC to join. The
// credential and the reconnect policy belong to the connect.Client.
type Config struct {
	// Endpoint is the host:port to dial. Empty means Authority on port 443.
	Endpoint string
	// Authority is the :authority the provider expects, exactly as it is
	// configured there. The provider compares it byte for byte, so a port
	// is sent only when the authority carries one.
	Authority string
	// ServerName is the TLS server name to verify. Empty means the host
	// part of Authority.
	ServerName string
	// RootCAs verifies the provider's certificate. Nil means the system
	// roots.
	RootCAs *x509.CertPool
	// InsecureSkipVerify disables certificate verification. For testing
	// only.
	InsecureSkipVerify bool
	// VPC is the Galactic-VPC selector, namespace/name.
	VPC string
	// AssignmentPolicy optionally limits the provider's IPv6 assignment.
	// A nil policy trusts the provider's assignment.
	AssignmentPolicy *AssignmentPolicy
	// Transport selects HTTP/3, HTTP/2 or both. Empty means TransportAuto.
	Transport Transport
	// DialTimeout bounds one connection attempt. Zero means 15 s.
	DialTimeout time.Duration
	// H3Retry is how long a tunnel that fell back to HTTP/2 waits before it
	// tries to move back to HTTP/3, without a reconnect. The wait doubles
	// after every failed attempt, up to 15 minutes, and starts over once an
	// HTTP/3 session comes up. Zero means 30 s; a negative value turns
	// moving back off. It applies only with TransportAuto.
	H3Retry time.Duration
}

// AssignmentPolicy limits the prefix assigned to the client.
type AssignmentPolicy struct {
	// AllowedPrefixes lists trusted IPv6 prefixes. The provider's full
	// assignment must fit within one entry.
	AllowedPrefixes []netip.Prefix
}

// Defaults and bounds for Config.H3Retry.
const (
	defaultH3Retry = 30 * time.Second
	maxH3Retry     = 15 * time.Minute
)

func (c Config) withDefaults() (Config, error) {
	if c.Authority == "" {
		return c, errors.New("masque: Authority is required")
	}
	if c.VPC == "" || !strings.Contains(c.VPC, "/") {
		return c, errors.New("masque: VPC is required, as namespace/name")
	}
	if c.AssignmentPolicy != nil {
		allowed := slices.Clone(c.AssignmentPolicy.AllowedPrefixes)
		if len(allowed) == 0 {
			return c, errors.New("masque: assignment policy requires at least one allowed IPv6 prefix")
		}
		for _, p := range allowed {
			if !validAssignmentPrefix(p) {
				return c, fmt.Errorf("masque: invalid allowed assignment prefix %s, want a canonical IPv6 prefix", p)
			}
		}
		c.AssignmentPolicy = &AssignmentPolicy{AllowedPrefixes: allowed}
	}
	if c.Endpoint == "" {
		c.Endpoint = c.Authority
		if _, _, err := net.SplitHostPort(c.Endpoint); err != nil {
			c.Endpoint = net.JoinHostPort(strings.Trim(c.Authority, "[]"), "443")
		}
	}
	if c.ServerName == "" {
		c.ServerName = c.Authority
		if host, _, err := net.SplitHostPort(c.Authority); err == nil {
			c.ServerName = host
		}
		c.ServerName = strings.Trim(c.ServerName, "[]")
	}
	switch c.Transport {
	case "":
		c.Transport = TransportAuto
	case TransportAuto, TransportH3, TransportH2:
	default:
		return c, fmt.Errorf("masque: unknown transport %q", c.Transport)
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 15 * time.Second
	}
	if c.H3Retry == 0 {
		c.H3Retry = defaultH3Retry
	}
	return c, nil
}

func (c Config) template() (*uritemplate.Template, error) {
	return uritemplate.New("https://" + c.Authority + templatePath)
}

func (c Config) requestURL() string {
	return "https://" + c.Authority + templatePath
}

func (c Config) tlsConfig(alpn string) *tls.Config {
	return &tls.Config{
		ServerName:         c.ServerName,
		RootCAs:            c.RootCAs,
		InsecureSkipVerify: c.InsecureSkipVerify, //nolint:gosec // opt-in for testing
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
	}
}
