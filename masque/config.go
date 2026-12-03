// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/yosida95/uritemplate/v3"

	connect "go.datum.net/connect-go/internal/core"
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
//
// Authority and VPC are required. A missing or malformed field makes
// connect.New and Dial fail with an error wrapping connect.ErrInvalidConfig.
//
// The client always uses TLS 1.3 or later and verifies the provider's
// certificate. Only [Config.InsecureSkipVerifyForTesting] turns
// verification off.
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

	// insecureSkipVerify is set only by InsecureSkipVerifyForTesting.
	insecureSkipVerify bool
}

// InsecureSkipVerifyForTesting returns a copy of c that does not verify the
// provider's certificate, for tests against a provider with a throwaway
// certificate. Never use it outside tests: anyone on the path can then
// read and change the tunnel. A connect.Client logs a warning on every
// attempt it makes with such a Config; Dial does not. To trust a private
// CA, set RootCAs instead.
func (c Config) InsecureSkipVerifyForTesting() Config {
	c.insecureSkipVerify = true
	return c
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

// withDefaults validates c and fills in its defaults. Every error wraps
// connect.ErrInvalidConfig.
func (c Config) withDefaults() (Config, error) {
	if c.Authority == "" {
		return c, connect.InvalidConfig("masque: Authority is required")
	}
	if !validAuthority(c.Authority) {
		return c, connect.InvalidConfig("masque: Authority %q is not a host with an optional port", c.Authority)
	}
	if c.VPC == "" {
		return c, connect.InvalidConfig("masque: VPC is required, as namespace/name")
	}
	if !validVPC(c.VPC) {
		return c, connect.InvalidConfig("masque: VPC %q is not namespace/name", c.VPC)
	}
	if c.AssignmentPolicy != nil {
		allowed := slices.Clone(c.AssignmentPolicy.AllowedPrefixes)
		if len(allowed) == 0 {
			return c, connect.InvalidConfig("masque: assignment policy requires at least one allowed IPv6 prefix")
		}
		for _, p := range allowed {
			if !validAssignmentPrefix(p) {
				return c, connect.InvalidConfig("masque: invalid allowed assignment prefix %s, want a canonical IPv6 prefix", p)
			}
		}
		c.AssignmentPolicy = &AssignmentPolicy{AllowedPrefixes: allowed}
	}
	if c.Endpoint != "" {
		if host, port, err := net.SplitHostPort(c.Endpoint); err != nil || host == "" || !validPort(port) {
			return c, connect.InvalidConfig("masque: Endpoint %q is not host:port", c.Endpoint)
		}
	} else {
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
		return c, connect.InvalidConfig("masque: unknown transport %q, want auto, h3 or h2", c.Transport)
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 15 * time.Second
	}
	if c.H3Retry == 0 {
		c.H3Retry = defaultH3Retry
	}
	return c, nil
}

// validAuthority reports whether a is a bare host with an optional port,
// which is all an HTTP :authority may hold here: no scheme, user, path,
// query or fragment.
func validAuthority(a string) bool {
	if strings.ContainsAny(a, "/?#@ \t\r\n") {
		return false
	}
	u, err := url.Parse("https://" + a)
	if err != nil || u.Host != a || u.Hostname() == "" {
		return false
	}
	// A colon after the host, outside an IPv6 literal, needs a port.
	if strings.HasSuffix(a, ":") || u.Port() != "" {
		return validPort(u.Port())
	}
	return true
}

// validPort reports whether p is a TCP or UDP port number from 1 to 65535.
func validPort(p string) bool {
	n, err := strconv.ParseUint(p, 10, 16)
	return err == nil && n > 0
}

// validVPC reports whether v is namespace/name: two non-empty parts, with
// no further slash, whitespace or control character.
func validVPC(v string) bool {
	ns, name, ok := strings.Cut(v, "/")
	return ok && ns != "" && name != "" && !strings.Contains(name, "/") &&
		strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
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
		InsecureSkipVerify: c.insecureSkipVerify, //nolint:gosec // set only by InsecureSkipVerifyForTesting
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
	}
}
