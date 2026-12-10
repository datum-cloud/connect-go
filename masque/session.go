// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dunglas/httpsfv"

	connect "go.datum.net/connect-go/internal/core"
)

// Session is one open CONNECT-IP session, the tunnel a Client forwards
// packets through.
//
// The provider may change the session's network while it is open: Network
// then returns the new one, and the packet rules apply to it at once. The
// provider ends a session on purpose with a SESSION_END capsule, and then
// ReadPacket and WritePacket fail with an error that wraps
// [connect.ErrReplaced] when another client took over the connector. Use
// errors.As with the core package's SessionEndedError for the other reasons.
type Session interface {
	// ReadPacket reads one IPv6 packet from the provider, one addressed to
	// the assigned prefix. It returns io.ErrShortBuffer when the packet does
	// not fit in b.
	ReadPacket(b []byte) (int, error)
	// WritePacket sends one IPv6 packet to the provider. It sends it only
	// from the assigned prefix to a destination in the routes, with its hop
	// limit decremented in the copy that goes out, and reports sent false,
	// and no error, for a packet it dropped instead. A non-nil icmp is an
	// ICMP error to deliver back to the packet's sender, such as a Packet
	// Too Big for a packet that is too large to send.
	WritePacket(b []byte) (sent bool, icmp []byte, err error)
	// Network is the network the provider assigned this session, as it
	// stands now.
	Network() connect.Network
	// HTTP is the HTTP version this session runs on.
	HTTP() HTTP
	// Close ends the session.
	Close() error
}

// networkUpdater is a Session that follows the provider's changes to its
// network after Dial returned. The channel gets a signal each time the
// network changed; Network returns the latest.
type networkUpdater interface {
	networkUpdates() <-chan struct{}
}

// networkUpdates returns the channel that signals when s's network changes,
// or nil when s never does.
func networkUpdates(s Session) <-chan struct{} {
	if u, ok := s.(networkUpdater); ok {
		return u.networkUpdates()
	}
	return nil
}

// dropReporter is a Session that drops received packets that break the
// contract's packet rules, and counts them through the function it is given.
type dropReporter interface {
	setDropCounter(func())
}

// StatusError is a request the provider refused. It matches
// [connect.ErrProviderStatus].
type StatusError struct {
	// HTTP is the HTTP version the request used.
	HTTP HTTP
	// Code is the HTTP status.
	Code int
	// Versions lists the contract versions in the response's
	// galactic-contract-versions header, when it has one.
	Versions []string
	// ProxyError is the error type in the response's Proxy-Status header
	// (RFC 9209), such as http_request_denied, when it has one.
	ProxyError string
	// ProxyDetails is the Proxy-Status details parameter that goes with
	// ProxyError: the provider's cause for the refusal, in a few words.
	ProxyDetails string

	hasVersions bool          // the response had a galactic-contract-versions header
	retryAfter  time.Duration // the 503's Retry-After delay, or zero
}

// RetryAfter is how long the provider asked the client to wait before its
// next request, from the Retry-After header of a 503. It is zero for any
// other status, and when the header is missing, malformed or in the past.
// A connect.Client waits at least this long, up to its Backoff.Max, before
// it reconnects.
func (e *StatusError) RetryAfter() time.Duration { return e.retryAfter }

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("masque: provider refused the %s request: %d %s", e.HTTP, e.Code, http.StatusText(e.Code))
	switch {
	case e.ProxyError != "" && e.ProxyDetails != "":
		msg += fmt.Sprintf(" (%s: %s)", e.ProxyError, e.ProxyDetails)
	case e.ProxyError != "":
		msg += fmt.Sprintf(" (%s)", e.ProxyError)
	}
	return msg
}

// Is reports whether target is [connect.ErrProviderStatus].
func (e *StatusError) Is(target error) bool { return target == connect.ErrProviderStatus }

// newStatusError builds the error for a refused request from the response's
// status and headers.
func newStatusError(h HTTP, code int, header http.Header) *StatusError {
	e := &StatusError{HTTP: h, Code: code}
	if code == http.StatusServiceUnavailable {
		e.retryAfter = parseRetryAfter(header.Get("Retry-After"), time.Now())
	}
	if values := header.Values("Galactic-Contract-Versions"); len(values) > 0 {
		e.hasVersions = true
		for _, v := range values {
			for part := range strings.SplitSeq(v, ",") {
				if part = strings.TrimSpace(part); part != "" {
					e.Versions = append(e.Versions, part)
				}
			}
		}
	}
	e.ProxyError, e.ProxyDetails = parseProxyStatus(header.Values("Proxy-Status"))
	return e
}

// parseProxyStatus returns the error type and details of a Proxy-Status
// header (RFC 9209). The header lists one member per proxy, starting with
// the one nearest the origin, so the first member with an error parameter
// names the cause; proxies nearer the client that pass the response on
// add none. It returns empty strings for a missing or malformed header.
func parseProxyStatus(values []string) (errorType, details string) {
	if len(values) == 0 {
		return "", ""
	}
	list, err := httpsfv.UnmarshalList(values)
	if err != nil {
		return "", ""
	}
	for _, m := range list {
		item, ok := m.(httpsfv.Item)
		if !ok || item.Params == nil {
			continue
		}
		v, ok := item.Params.Get("error")
		if !ok {
			continue
		}
		errorType = sfvString(v)
		if errorType == "" {
			continue
		}
		if v, ok := item.Params.Get("details"); ok {
			details = sfvString(v)
		}
		return errorType, details
	}
	return "", ""
}

// sfvString returns a structured-field token or string as a string, and an
// empty string for any other value.
func sfvString(v any) string {
	switch s := v.(type) {
	case httpsfv.Token:
		return string(s)
	case string:
		return s
	}
	return ""
}

// parseRetryAfter returns the delay a Retry-After value asks for, in
// delta-seconds or as an HTTP-date measured from now (RFC 9110, section
// 10.2.3). It returns zero for an empty or malformed value and for a date
// that is not after now.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if v[0] >= '0' && v[0] <= '9' {
		// ParseUint can report an overflow before it reaches a bad byte,
		// so check every byte is a digit first.
		if strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return 0
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if errors.Is(err, strconv.ErrRange) {
			return math.MaxInt64 // digits only, more seconds than a Duration holds
		}
		if err != nil {
			return 0
		}
		if n > math.MaxInt64/uint64(time.Second) {
			return math.MaxInt64
		}
		return time.Duration(n) * time.Second
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	return max(t.Sub(now), 0)
}

// incompatibleContract returns the error for a provider that refused the
// SDK's contract version with a 400 and a galactic-contract-versions header,
// or nil for any other refusal.
func (e *StatusError) incompatibleContract() error {
	if e.Code != http.StatusBadRequest || !e.hasVersions {
		return nil
	}
	return &connect.IncompatibleContractError{Version: connect.ContractVersion, Supported: e.Versions}
}

// ErrNoAssignment means the provider admitted the request but assigned no
// IPv6 address in time, or took it away. It is [connect.ErrNoAssignment].
var ErrNoAssignment = connect.ErrNoAssignment

// Dial opens one session over HTTP version h, which must be HTTPH3 or
// HTTPH2, with token as the bearer credential. Most callers use a
// connect.Client instead, which adds fallback, moves between HTTP versions,
// credential refresh and reconnects. A configuration error wraps
// connect.ErrInvalidConfig.
//
// Dial rejects advertisements with more than 1024 address ranges or
// advertisements whose ranges expand to more than 1024 IPv6 prefixes.
func Dial(ctx context.Context, cfg Config, h HTTP, token string) (Session, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	switch h {
	case HTTPH3:
		return dialH3(ctx, cfg, token)
	case HTTPH2:
		return dialH2(ctx, cfg, token)
	default:
		return nil, fmt.Errorf("masque: Dial needs h3 or h2, not %q", h)
	}
}

func validAssignmentPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && prefix.Addr().Is6() && !prefix.Addr().Is4In6()
}

// networkFromAssignment checks the whole assigned prefix before deriving the
// client address. The client sends from the first address after the prefix's own.
func networkFromAssignment(prefix netip.Prefix, policy *AssignmentPolicy) (connect.Network, error) {
	if !validAssignmentPrefix(prefix) {
		return connect.Network{}, fmt.Errorf("masque: provider assigned %s, want a canonical IPv6 prefix", prefix)
	}
	if policy != nil && !slices.ContainsFunc(policy.AllowedPrefixes, func(p netip.Prefix) bool {
		return p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr())
	}) {
		return connect.Network{}, fmt.Errorf("masque: assigned prefix %s is outside the assignment policy", prefix)
	}
	addr := prefix.Addr()
	if prefix.Bits() < 128 {
		addr = addr.Next()
	}
	if !addr.IsGlobalUnicast() {
		return connect.Network{}, fmt.Errorf("masque: provider assigned %s, want an IPv6 unicast address", prefix)
	}
	return connect.Network{Prefix: prefix, Address: addr, MTU: InnerMTU}, nil
}
