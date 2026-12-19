// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.datum.net/connect-go/internal/core"
	"go.datum.net/connect-go/masque"
)

// State is where a Client is in its session lifecycle.
type State string

// Client states. Revoked, Replaced and Incompatible are terminal; the others
// are part of the reconnect loop.
const (
	StateConnecting   State = "connecting"
	StateUp           State = "up"           // forwarding on the preferred path
	StateFallback     State = "fallback"     // forwarding on a fallback path
	StateDown         State = "down"         // reconnecting after backoff
	StateRevoked      State = "revoked"      // the credential stays refused
	StateReplaced     State = "replaced"     // another client took over the connector
	StateIncompatible State = "incompatible" // the provider doesn't support the contract version
)

// Event reports a state change. Network and Path are set when State is Up
// or Fallback; Err is set when State is Down, Revoked, Replaced or
// Incompatible.
//
// A client in Up or Fallback sends another event in the same state, with the
// updated Network, when the provider changes the network during a session.
type Event struct {
	State   State
	Network Network
	Path    Path
	Err     error
}

// Stats counts what a Client has forwarded.
type Stats struct {
	PacketsOut, PacketsIn uint64
	BytesOut, BytesIn     uint64
	// Reconnects counts tunnels that came up and later went down.
	Reconnects uint64
	// Dropped counts packets the Client did not forward: device packets
	// from outside the assigned prefix or to destinations outside the
	// routes, received packets to addresses outside the prefix, and packets
	// the transport's own rules drop, such as a MASQUE packet whose hop
	// limit would reach zero.
	Dropped uint64
	// Path is the path of the current or last tunnel.
	Path Path
}

// Backoff is an exponential reconnect backoff.
type Backoff struct {
	Initial time.Duration
	Max     time.Duration
}

// DefaultBackoff waits 1 s after the first failure, doubling up to 30 s.
var DefaultBackoff = Backoff{Initial: time.Second, Max: 30 * time.Second}

// stableAfter is how long a tunnel must stay up, from its first Up, for
// the backoff to start over from Initial. It is a variable so tests can
// shorten it; New copies it into the Client.
var stableAfter = time.Minute

// eventBuffer is how many events Events holds for a slow reader.
const eventBuffer = 16

// keyRetryInitial and keyRetryMax pace the retries of a KeySource's
// credential after a 401: the first wait is keyRetryInitial, and it doubles
// up to keyRetryMax. They are variables so tests can shorten them; New
// copies them into the Client.
var (
	keyRetryInitial = time.Second
	keyRetryMax     = 8 * time.Second
)

// Config describes a Client: its MASQUE tunnel configuration, a credential
// source, and optionally a backoff and a logger.
type Config struct {
	// MASQUE describes how to reach the provider and which VPC to join.
	// Required: its Authority and VPC must be set.
	MASQUE masque.Config
	// Credential supplies the bearer token for every attempt. Required. A
	// source that implements [AudienceSource] is asked for a credential
	// for the host of MASQUE.Authority, and one that implements
	// [KeySource] has its refusals handled as KeySource describes.
	Credential CredentialSource
	// Backoff bounds the wait between attempts. Zero values take
	// DefaultBackoff's.
	Backoff Backoff
	// Logger receives the client's logs, the tunnel's included. Nil means
	// slog.Default. An error from the credential source is logged without
	// its text, which only the Down event carries.
	Logger *slog.Logger
}

// Client keeps one MASQUE tunnel up.
type Client struct {
	cfg         Config
	driver      core.Driver
	log         *slog.Logger
	stableAfter time.Duration
	// clientID is the galactic-client-id every session of this client
	// carries: 16 random bytes in unpadded base64url.
	clientID string
	// audience is the host of the configured authority, lowercase and
	// without a port, which an AudienceSource signs its credentials for.
	audience string
	// key is the credential source when it is a KeySource, and nil
	// otherwise.
	key core.KeySource
	// keyRetryInitial and keyRetryMax pace a KeySource's retries after a
	// 401.
	keyRetryInitial, keyRetryMax time.Duration

	// emu serializes sends on events with the state they report, so the
	// newest event is always the last one buffered and state matches it.
	emu     sync.Mutex
	events  chan Event
	state   State
	network Network

	// changed carries a NetworkChanged call to Run.
	changed chan struct{}

	packetsOut, packetsIn atomic.Uint64
	bytesOut, bytesIn     atomic.Uint64
	reconnects            atomic.Uint64
	dropped               atomic.Uint64

	pmu  sync.Mutex
	path Path
}

// New validates the complete cfg and returns a Client. Every error it
// returns wraps [ErrInvalidConfig]: a credential source or a required part
// of the MASQUE configuration is missing or malformed, or a [KeySource]
// can't sign for the configured authority and VPC.
func New(cfg Config) (*Client, error) {
	if cfg.Credential == nil {
		return nil, core.InvalidConfig("connect: Credential is required")
	}
	d, err := core.NewDriver(cfg.MASQUE)
	if err != nil {
		return nil, err
	}
	if err := checkKeySource(cfg); err != nil {
		return nil, err
	}
	return newClient(cfg, d), nil
}

// checkKeySource checks that a KeySource can sign for cfg's authority and
// VPC: the authority's host must be a name, since a key's credential names
// the gateway's host, and the VPC must be the one the key is authorized for.
// cfg.MASQUE is already known to be valid.
func checkKeySource(cfg Config) error {
	ks, ok := cfg.Credential.(core.KeySource)
	if !ok {
		return nil
	}
	if _, err := netip.ParseAddr(authorityHost(cfg.MASQUE.Authority)); err == nil {
		return core.InvalidConfig("connect: a Connector key needs an authority whose host is a name, not the IP address in %q", cfg.MASQUE.Authority)
	}
	if v := ks.VPC(); v != cfg.MASQUE.VPC {
		return core.InvalidConfig("connect: the Connector key is for VPC %q, not the client's VPC %q", v, cfg.MASQUE.VPC)
	}
	if p := ks.Propagation(); p <= 0 {
		return core.InvalidConfig("connect: the Connector key's propagation %v is not positive", p)
	}
	return nil
}

// authorityHost is the host of authority, in lowercase and without a port
// or IPv6 brackets.
func authorityHost(authority string) string {
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// newClient returns a Client that runs d, filling in cfg's defaults. Tests
// pass a fake d.
func newClient(cfg Config, d core.Driver) *Client {
	if cfg.Backoff.Initial <= 0 {
		cfg.Backoff.Initial = DefaultBackoff.Initial
	}
	if cfg.Backoff.Max <= 0 {
		cfg.Backoff.Max = DefaultBackoff.Max
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	key, _ := cfg.Credential.(core.KeySource)
	return &Client{
		cfg:             cfg,
		driver:          d,
		log:             cfg.Logger,
		stableAfter:     stableAfter,
		clientID:        newClientID(),
		audience:        authorityHost(cfg.MASQUE.Authority),
		key:             key,
		keyRetryInitial: keyRetryInitial,
		keyRetryMax:     keyRetryMax,
		events:          make(chan Event, eventBuffer),
		state:           StateDown,
		changed:         make(chan struct{}, 1),
	}
}

// newClientID returns a random identifier for a client: 16 random bytes in
// unpadded base64url, 22 characters.
func newClientID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand doesn't fail
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Events delivers state changes in order. It is never closed; stop reading
// after Run returns.
//
// The channel holds the 16 most recent events. When a reader falls behind
// and the buffer is full, the oldest buffered event is discarded to make
// room, so a reader may miss intermediate states but always receives the
// newest one, such as the Up that follows a burst of failed attempts. A
// reader that needs the current state rather than the history can call
// [Client.State] and [Client.Network] at any time.
func (c *Client) Events() <-chan Event { return c.events }

// State returns the state of the most recent event. Before Run starts, and
// after it returns nil, it is [StateDown]. It is safe for concurrent use.
func (c *Client) State() State {
	c.emu.Lock()
	defer c.emu.Unlock()
	return c.state
}

// Network returns the network of the current tunnel and true while the
// state is [StateUp] or [StateFallback], and false otherwise. It is the
// Network of the most recent Up or Fallback event, so a consumer that
// missed that event can still apply it. It is safe for concurrent use.
func (c *Client) Network() (Network, bool) {
	c.emu.Lock()
	defer c.emu.Unlock()
	if c.state != StateUp && c.state != StateFallback {
		return Network{}, false
	}
	return cloneNetwork(c.network), true
}

// cloneNetwork returns nw with its own copy of Routes, so the copy and nw
// can be changed independently.
func cloneNetwork(nw Network) Network {
	nw.Routes = slices.Clone(nw.Routes)
	return nw
}

// NetworkChanged tells the Client that the host's network changed, for
// example from Wi-Fi to cellular, so the current tunnel may be on a dead
// path. If a tunnel is running or being set up, the Client ends it,
// reports [StateDown] with an error wrapping [ErrNetworkChanged], and
// reconnects at once. If the Client is waiting out a backoff, it stops
// waiting and reconnects at once. Either way the backoff starts over from
// Backoff.Initial. Run does not return because of it.
//
// It never blocks, may be called from any goroutine at any time, and does
// nothing when Run is not running a tunnel or waiting to retry. Calls that
// arrive before Run handles the first are merged into one.
func (c *Client) NetworkChanged() {
	select {
	case c.changed <- struct{}{}:
	default: // one is already pending
	}
}

// Stats returns the forwarding counters.
func (c *Client) Stats() Stats {
	c.pmu.Lock()
	path := c.path
	c.pmu.Unlock()
	return Stats{
		PacketsOut: c.packetsOut.Load(), PacketsIn: c.packetsIn.Load(),
		BytesOut: c.bytesOut.Load(), BytesIn: c.bytesIn.Load(),
		Reconnects: c.reconnects.Load(), Dropped: c.dropped.Load(),
		Path: path,
	}
}

// emit records ev as the current state and delivers it. When the buffer
// is full it discards the oldest buffered event, so the newest one is
// never lost and the sender never blocks. The state keeps its own copy of
// ev's routes, so a reader that changes the event's routes doesn't change
// what [Client.Network] reports.
func (c *Client) emit(ev Event) {
	c.emu.Lock()
	defer c.emu.Unlock()
	c.setStateLocked(ev.State, ev.Network)
	for {
		select {
		case c.events <- ev:
			return
		default:
		}
		// Only emit sends, under emu, so after this receive (or a
		// reader's) there is room for ev.
		select {
		case <-c.events:
		default:
		}
	}
}

// setIdle records that Run stopped without an event: state goes back to
// Down and Network reports nothing.
func (c *Client) setIdle() {
	c.emu.Lock()
	defer c.emu.Unlock()
	if c.state != StateRevoked && c.state != StateReplaced && c.state != StateIncompatible {
		c.setStateLocked(StateDown, Network{})
	}
}

func (c *Client) setStateLocked(s State, nw Network) {
	c.state = s
	if s == StateUp || s == StateFallback {
		c.network = cloneNetwork(nw)
	} else {
		c.network = Network{}
	}
}

// credential asks the source for a credential, treating a nil one as an
// error. An AudienceSource is asked for one for the client's audience.
func (c *Client) credential(ctx context.Context) (Credential, error) {
	var (
		cred Credential
		err  error
	)
	if as, ok := c.cfg.Credential.(core.AudienceSource); ok {
		cred, err = as.CredentialFor(ctx, c.audience)
	} else {
		cred, err = c.cfg.Credential.Credential(ctx)
	}
	if err != nil {
		return nil, &sourceError{err: err}
	}
	if cred == nil {
		return nil, errors.New("connect: credential: the source returned no credential and no error")
	}
	return cred, nil
}

// sourceError is an error the credential source returned. The caller gets
// it whole, in the Down event, and errors.Is and errors.As reach the
// source's error through it. The client's logs carry only logText, because
// a source's diagnostic can hold credential material.
type sourceError struct{ err error }

func (e *sourceError) Error() string { return "connect: credential: " + e.err.Error() }
func (e *sourceError) Unwrap() error { return e.err }

// logText is the error as the client logs it: the source's text replaced
// by a note that it was withheld.
func logText(err error) string {
	if _, ok := errors.AsType[*sourceError](err); ok {
		return "connect: credential: the credential source failed (its error is in the Down event, not the log)"
	}
	return err.Error()
}

// Run keeps the tunnel up, forwarding packets between it and dev, until ctx
// ends, returning nil, or until the credential is revoked, another client
// takes over the connector, or the provider refuses the contract version,
// returning an error that wraps [ErrRevoked], [ErrReplaced] or
// [ErrIncompatibleContract]. It reconnects with backoff after every other
// failure.
//
// When the provider refuses the credential ([ErrCredentialRefused]), Run
// asks the credential source again and connects once more at once. It stops with
// ErrRevoked if the source returns the same credential, or if the fresh
// one is refused too. That covers expiry and rotation without retrying a
// revoked credential forever.
//
// When the provider ends a session because its credential expired or was
// retired, Run reports Down with an error wrapping [ErrCredentialRefused]
// and asks the source again. If the tunnel had come up and the source
// returns a different credential, Run reconnects at once; otherwise it
// reconnects after the backoff.
//
// A [KeySource] doesn't follow that refetch-once rule: Run retries its 401s
// until a deadline and stops at its first 403, as KeySource describes.
//
// [Client.NetworkChanged] ends the current attempt and reconnects at once
// without ending Run.
//
// Run reads dev from one goroutine that lasts across reconnects, so a
// packet read during a reconnect reaches the next tunnel. Before Run
// returns it stops that reader and leaves dev open: closing the device is
// the caller's, after Run has returned. For a device whose Read can be
// ended, as [Device] lists, the reader has stopped reading by the time Run
// returns, so dev can be passed to the next Run without losing a packet.
// Any other device's reader exits only once its current Read returns, and
// drops the packets that Read returns.
func (c *Client) Run(ctx context.Context, dev Device) error {
	defer c.driver.Release()
	defer c.setIdle()
	c.clearNetworkChanged() // calls made before Run have nothing to end
	wait := c.cfg.Backoff.Initial
	var pending Credential     // a refetched credential to try next
	var pendingRefused bool    // pending was fetched after a refusal ended an attempt
	var keyRetry keyRetryState // a KeySource's 401 deadline and retry wait
	for {
		c.emit(Event{State: StateConnecting})

		cred := pending
		pending = nil
		refetched := cred != nil && pendingRefused
		pendingRefused = false
		if cred == nil {
			var err error
			if cred, err = c.credential(ctx); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				if !c.down(ctx, err, &wait) {
					return nil
				}
				continue
			}
		}

		rep := &reporter{c: c}
		changed, err := c.runDriver(ctx, dev, cred, rep)
		if ctx.Err() != nil {
			return nil
		}
		upAt, wasUp := rep.upTime()
		if wasUp {
			keyRetry = keyRetryState{} // a tunnel that came up closes the deadline
		}

		switch {
		case errors.Is(err, ErrRevoked):
			c.emit(Event{State: StateRevoked, Err: err})
			return err
		case errors.Is(err, ErrReplaced):
			c.emit(Event{State: StateReplaced, Err: err})
			return err
		case errors.Is(err, ErrIncompatibleContract):
			c.emit(Event{State: StateIncompatible, Err: err})
			return err
		case changed:
			if wasUp {
				c.reconnects.Add(1)
			}
			wait = c.cfg.Backoff.Initial
			c.networkChangeHandled()
			c.log.Info("network changed; reconnecting")
			c.emit(Event{State: StateDown, Err: fmt.Errorf("connect: reconnecting: %w", ErrNetworkChanged)})
			continue
		case c.key != nil && errors.Is(err, ErrCredentialRefused) && refusalStatus(err) == http.StatusForbidden:
			// A key authorized for another VPC; a new token can't fix it.
			err = fmt.Errorf("%w: the provider refused the Connector key with 403: %w", ErrRevoked, err)
			c.emit(Event{State: StateRevoked, Err: err})
			return err
		case c.key != nil && errors.Is(err, ErrCredentialRefused) && !wasUp:
			// Possibly a key the provider doesn't know of yet: retry with a
			// new token until the deadline.
			d, ok := keyRetry.next(time.Now(), c.key.Propagation(), c.keyRetryInitial, c.keyRetryMax)
			if !ok {
				err = fmt.Errorf("%w: the Connector key was still refused %v after the first refusal: %w", ErrRevoked, c.key.Propagation(), err)
				c.emit(Event{State: StateRevoked, Err: err})
				return err
			}
			c.log.Warn("Connector key refused; retrying with a new token", "retry_in", d)
			c.emit(Event{State: StateDown, Err: err})
			// The deadline paces this wait, so a network change that cuts it
			// short must not reset or double the backoff of other failures.
			keyWait := d
			if !c.sleepFor(ctx, &keyWait, d) {
				return nil
			}
			continue
		case errors.Is(err, ErrCredentialRefused) && !wasUp:
			if refetched {
				err = fmt.Errorf("%w: a fresh credential was refused too: %w", ErrRevoked, err)
				c.emit(Event{State: StateRevoked, Err: err})
				return err
			}
			next, ferr := c.credential(ctx)
			if ferr != nil {
				if ctx.Err() != nil {
					return nil
				}
				if !c.down(ctx, ferr, &wait) {
					return nil
				}
				continue
			}
			if core.Equal(next, cred) {
				err = fmt.Errorf("%w: the source returned the refused credential again: %w", ErrRevoked, err)
				c.emit(Event{State: StateRevoked, Err: err})
				return err
			}
			c.log.Info("credential refused; retrying with a fresh one")
			pending, pendingRefused = next, true
			continue
		case endedWith(err, core.EndCredential):
			// The provider retired the credential of a session. Report it,
			// then fetch the credential again, as for a refusal.
			if wasUp {
				c.reconnects.Add(1)
				if time.Since(upAt) > c.stableAfter {
					wait = c.cfg.Backoff.Initial
				}
			}
			err = fmt.Errorf("%w: %w", ErrCredentialRefused, err)
			c.emit(Event{State: StateDown, Err: err})
			next, ferr := c.credential(ctx)
			if ferr != nil {
				if ctx.Err() != nil {
					return nil
				}
				if !c.down(ctx, ferr, &wait) {
					return nil
				}
				continue
			}
			pending = next
			if wasUp && !core.Equal(next, cred) {
				c.log.Info("credential retired; reconnecting with the new one at once")
				continue
			}
			c.log.Warn("credential retired", "retry_in", wait)
			if !c.sleep(ctx, &wait) {
				return nil
			}
			continue
		}

		if wasUp {
			c.reconnects.Add(1)
			if time.Since(upAt) > c.stableAfter {
				wait = c.cfg.Backoff.Initial
			}
		}
		if err == nil {
			err = errors.New("connect: tunnel ended")
		}
		if !c.down(ctx, err, &wait) {
			return nil
		}
	}
}

// runDriver runs the tunnel once under its own context, which a
// NetworkChanged call cancels. changed reports whether one did. The
// reporter is ended when Run returns, so a late Up is ignored.
func (c *Client) runDriver(ctx context.Context, dev Device, cred Credential, rep *reporter) (changed bool, err error) {
	// A call that arrived while no driver ran, such as during the
	// credential fetch, predates this attempt.
	c.clearNetworkChanged()

	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	var kicked atomic.Bool
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-c.changed:
			kicked.Store(true)
			cancel()
		case <-actx.Done():
		}
	}()

	err = c.driver.Run(actx, dev, cred, c.clientID, rep)
	rep.end()
	cancel()
	<-watched
	return kicked.Load(), err
}

// clearNetworkChanged discards a pending NetworkChanged call.
func (c *Client) clearNetworkChanged() {
	select {
	case <-c.changed:
	default:
	}
}

// down reports the tunnel down, waits out the backoff and doubles it. When
// err carries a delay the provider asked for, such as a 503's Retry-After,
// down waits the longer of that delay and the backoff, but never longer
// than Backoff.Max, and then doubles the backoff as usual. A
// NetworkChanged call cuts the wait short and resets the backoff. It
// returns false when ctx ended during the wait.
func (c *Client) down(ctx context.Context, err error, wait *time.Duration) bool {
	d := c.retryWait(err, *wait)
	c.log.Warn("tunnel down", "err", logText(err), "retry_in", d)
	c.emit(Event{State: StateDown, Err: err})
	return c.sleepFor(ctx, wait, d)
}

// retryAfter is implemented by a driver error that carries the delay the
// provider asked for before the next attempt, such as masque.StatusError
// for a 503 with a Retry-After header.
type retryAfter interface {
	error
	RetryAfter() time.Duration
}

// retryWait is how long to wait after err with the backoff at wait: wait,
// or the delay err asks for when that is longer, capped at Backoff.Max.
func (c *Client) retryWait(err error, wait time.Duration) time.Duration {
	ra, ok := errors.AsType[retryAfter](err)
	if !ok {
		return wait
	}
	return max(wait, min(ra.RetryAfter(), c.cfg.Backoff.Max))
}

// sleep waits out the backoff and doubles it, as down does after it reports.
func (c *Client) sleep(ctx context.Context, wait *time.Duration) bool {
	return c.sleepFor(ctx, wait, *wait)
}

// sleepFor waits d, then doubles the backoff at wait. A NetworkChanged call
// cuts the wait short and resets the backoff instead.
func (c *Client) sleepFor(ctx context.Context, wait *time.Duration, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-c.changed:
		c.log.Info("network changed; retrying now")
		*wait = c.cfg.Backoff.Initial
		c.networkChangeHandled()
		return true
	case <-t.C:
	}
	*wait = min(*wait*2, c.cfg.Backoff.Max)
	return true
}

// networkChangeHandled tells a driver that keeps state across runs, such as
// a path to skip, that the host's network changed.
func (c *Client) networkChangeHandled() {
	if n, ok := c.driver.(core.NetworkChanger); ok {
		n.NetworkChanged()
	}
}

// refusalStatus is the HTTP status the provider refused a credential with,
// or zero when err doesn't carry one.
func refusalStatus(err error) int {
	if se, ok := errors.AsType[*masque.StatusError](err); ok {
		return se.Code
	}
	return 0
}

// keyRetryState is a KeySource's deadline for 401s and the wait before the
// next retry. Its zero value has no deadline open.
type keyRetryState struct {
	deadline time.Time
	wait     time.Duration
}

// next records a 401 at now and returns how long to wait before the next
// attempt, or false when now is at or past the deadline. The first 401
// opens the deadline, propagation later. The wait starts at initial and
// doubles after each 401 up to maxWait, and a wait that would end after the
// deadline is cut short so the last attempt is made at the deadline.
func (k *keyRetryState) next(now time.Time, propagation, initial, maxWait time.Duration) (time.Duration, bool) {
	if k.deadline.IsZero() {
		k.deadline = now.Add(propagation)
		k.wait = initial
	}
	left := k.deadline.Sub(now)
	if left <= 0 {
		return 0, false
	}
	d := min(k.wait, left)
	k.wait = min(k.wait*2, maxWait)
	return d, true
}

// endedWith reports whether err is a session the provider ended with the
// given SESSION_END reason.
func endedWith(err error, reason uint64) bool {
	se, ok := errors.AsType[*core.SessionEndedError](err)
	return ok && se.Reason == reason
}

// reporter is the core.Reporter for one run of the tunnel. Its methods are safe for
// concurrent use and after Run returns: the counters are atomic, and Up is
// ignored once the run has ended.
type reporter struct {
	c *Client

	mu    sync.Mutex
	upAt  time.Time // the first Up of this run
	ended bool
}

func (r *reporter) Up(nw Network, path Path) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		r.c.log.Debug("ignoring Up reported after the driver's Run returned")
		return
	}
	if r.upAt.IsZero() {
		r.upAt = time.Now()
	}
	r.c.pmu.Lock()
	r.c.path = path
	r.c.pmu.Unlock()

	state := StateUp
	if path.Fallback {
		state = StateFallback
	}
	r.c.log.Info("tunnel up", "transport", path.Transport, "fallback", path.Fallback, "network", nw.String())
	// Emitting under mu orders this event before end, so no Up follows
	// the Down that reports this run's end. The event gets its own copy of
	// the routes: the driver keeps nw to compare later updates with, and a
	// reader that changes the event's routes must not change that copy.
	r.c.emit(Event{State: state, Network: cloneNetwork(nw), Path: path})
}

func (r *reporter) Sent(n int) {
	r.c.packetsOut.Add(1)
	r.c.bytesOut.Add(uint64(n))
}

func (r *reporter) Received(n int) {
	r.c.packetsIn.Add(1)
	r.c.bytesIn.Add(uint64(n))
}

func (r *reporter) Dropped() { r.c.dropped.Add(1) }

func (r *reporter) Logger() *slog.Logger { return r.c.log }

// Credential asks the credential source for the credential, for a driver
// that dials again during the run.
func (r *reporter) Credential(ctx context.Context) (Credential, error) {
	return r.c.credential(ctx)
}

// FinalRefusal reports whether a refusal with status ends the run even on a
// move's new session: a KeySource's 403.
func (r *reporter) FinalRefusal(status int) bool {
	return r.c.key != nil && status == http.StatusForbidden
}

var (
	_ core.Reporter          = (*reporter)(nil)
	_ core.CredentialFetcher = (*reporter)(nil)
	_ core.RefusalPolicy     = (*reporter)(nil)
)

// end marks the run over; later Up calls are ignored.
func (r *reporter) end() {
	r.mu.Lock()
	r.ended = true
	r.mu.Unlock()
}

func (r *reporter) upTime() (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.upAt, !r.upAt.IsZero()
}
