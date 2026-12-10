// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/yosida95/uritemplate/v3"

	connect "go.datum.net/connect-go/internal/core"
)

// HTTP selects the HTTP version a session uses to reach the provider. It is
// the contract's `http` setting; the contract calls the protocol itself,
// MASQUE, the transport.
type HTTP string

// HTTP versions a Config can ask for. A Path's transport value is "h3" or
// "h2", the name of the version the tunnel runs on.
const (
	// HTTPAuto tries HTTP/3 first and falls back to HTTP/2.
	HTTPAuto HTTP = "auto"
	// HTTPH3 is CONNECT-IP over HTTP/3 with HTTP Datagrams.
	HTTPH3 HTTP = "h3"
	// HTTPH2 is CONNECT-IP over HTTP/2 Extended CONNECT with capsules.
	HTTPH2 HTTP = "h2"
)

// H3RetryOff is the value of [Config.H3Retry] that turns the move back to
// HTTP/3 off. It is the contract's h3Retry of 0, which Go's zero value can't
// spell because it means the default.
const H3RetryOff time.Duration = -1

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
	//
	// When the host is a name, a connect.Client dials HTTP/3 and HTTP/2 to
	// the same address of it, so the provider sees one client address
	// whichever version a session uses. The first address the resolver
	// returns sets the preferred family, as for a plain TCP dial; the
	// client keeps using the address that last completed a handshake,
	// across reconnects, while the name still resolves to it, and tries the
	// other addresses, alternating families, when it stops answering.
	// [Dial] on its own remembers no address: each call looks the name up
	// again, so separate calls for HTTP/3 and HTTP/2 can reach different
	// addresses.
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
	// HTTP selects HTTP/3, HTTP/2 or both. Empty means HTTPAuto.
	HTTP HTTP
	// DialTimeout bounds one connection attempt. Zero means 15 s.
	DialTimeout time.Duration
	// H3Retry is how long a tunnel that fell back to HTTP/2 waits before it
	// tries to move back to HTTP/3, without a reconnect. The wait doubles
	// after every failed attempt, up to 15 minutes or H3Retry if that is
	// longer, and starts over once an HTTP/3 session comes up or the host's
	// network changes. Zero means 30 s; [H3RetryOff] turns moving back off,
	// and any other negative value is invalid. It applies only with HTTPAuto.
	H3Retry time.Duration

	// insecureSkipVerify is set only by InsecureSkipVerifyForTesting.
	insecureSkipVerify bool
	// clientID is the galactic-client-id, which a Client sets so that every
	// session it opens carries the same one.
	clientID string
	// h3Readers is set only by tests, to wrap what an HTTP/3 session's
	// readers read.
	h3Readers *h3ReaderHook
	// gateway remembers the gateway's addresses across a driver's
	// sessions. Nil, as for Dial on its own, remembers nothing.
	gateway *gatewayBook
	// lookup resolves the endpoint's host; nil means the default resolver.
	// Only tests set it.
	lookup lookupFunc
}

// withClientID returns a copy of c that sends id as its galactic-client-id.
func (c Config) withClientID(id string) Config {
	c.clientID = id
	return c
}

// requestHeader returns the headers every session request carries besides
// its pseudo-headers, whatever the HTTP version, with lower-case names as
// HTTP/2 and HTTP/3 send them.
func (c Config) requestHeader(credential string) map[string]string {
	h := map[string]string{
		"capsule-protocol":          "?1",
		"authorization":             "Bearer " + credential,
		"galactic-vpc":              c.VPC,
		"galactic-contract-version": connect.ContractVersion,
		"galactic-client-id":        c.clientID,
	}
	if v := sdkVersion(); v != "" {
		h["galactic-sdk-version"] = v
	}
	return h
}

// newClientID returns a random galactic-client-id: 16 random bytes in
// unpadded base64url, 22 characters.
func newClientID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand doesn't fail
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// sdkVersion is the build version of connect-go in the running binary, as
// the module system recorded it, or "" when there is none, as in a build
// from a working tree. It names the build for the provider's diagnostics
// and never affects compatibility.
func sdkVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	const path = "go.datum.net/connect-go"
	v := ""
	if bi.Main.Path == path {
		v = bi.Main.Version
	}
	for _, d := range bi.Deps {
		if d.Path == path {
			v = d.Version
		}
	}
	if v == "(devel)" {
		return ""
	}
	return v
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

// Defaults and bounds for Config.H3Retry. HTTP/3 is also skipped for
// defaultH3Retry after it fails when moving back is off.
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
	switch c.HTTP {
	case "":
		c.HTTP = HTTPAuto
	case HTTPAuto, HTTPH3, HTTPH2:
	default:
		return c, connect.InvalidConfig("masque: unknown HTTP version %q, want auto, h3 or h2", c.HTTP)
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 15 * time.Second
	}
	switch {
	case c.H3Retry == 0:
		c.H3Retry = defaultH3Retry
	case c.H3Retry < 0 && c.H3Retry != H3RetryOff:
		return c, connect.InvalidConfig("masque: H3Retry %v is negative; use H3RetryOff to turn moving back off", c.H3Retry)
	}
	if c.clientID == "" {
		c.clientID = newClientID()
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
