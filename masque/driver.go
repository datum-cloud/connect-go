// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// deviceOffset is the room kept in front of every packet in a device
// buffer: wireguard-go reads and writes a virtio-net header there on Linux
// when TUN offloads are on.
const deviceOffset = 16

// maxPacket sizes the packet buffers. A device read can return segments of
// an offloaded packet, so buffers fit the largest IPv6 packet, not the MTU.
const maxPacket = 65535

// handoffGrace is how long Run waits for a move back to HTTP/3 to finish
// once the HTTP/2 session has ended. The provider ends the HTTP/2 session
// as it admits the HTTP/3 one, so an end during the move is usually the
// handoff, and the HTTP/3 session follows within moments. When it doesn't,
// the HTTP/2 session ended for another reason and Run gives up the attempt
// so the Client can reconnect.
const handoffGrace = 5 * time.Second

// dialFunc opens one session; Dial in production, a fake in tests.
type dialFunc func(ctx context.Context, cfg Config, h HTTP, token string) (Session, error)

// driver is the MASQUE CONNECT-IP transport that a connect.Client runs; the
// Client builds it from its masque.Config. One driver serves one Client,
// whose Runs never overlap: it keeps the HTTP/3 retry backoff and the
// device reader across Runs.
//
// The driver reads the device from one goroutine of its own, which
// outlives each Run so that packets read during a reconnect reach the next
// Run instead of being dropped. The Client calls Release once its own Run
// returns, to stop that reader; the device itself stays open and is the
// caller's to close. Release ends the reader's Read in progress when the
// device supports that, as connect.Device describes.
type driver struct {
	cfg     Config
	dial    dialFunc
	handoff time.Duration // handoffGrace; shorter in tests

	mu     sync.Mutex
	h3Wait time.Duration // the wait before the next move back to HTTP/3
	h3Next time.Time     // HTTP/3 failed; don't try it again before this
	pump   *devicePump   // reads the device across Runs
	// released is the pump Release stopped, until the next pump takes the
	// packets it carries.
	released *devicePump
	closed   bool
}

var (
	_ connect.Driver         = (*driver)(nil)
	_ connect.NetworkChanger = (*driver)(nil)
)

// init registers the driver's constructor with the connect package, which
// imports masque and so always finds it registered.
func init() {
	connect.RegisterDriver(func(cfg any) (connect.Driver, error) {
		c, ok := cfg.(Config)
		if !ok {
			return nil, fmt.Errorf("masque: want a masque.Config, got %T", cfg)
		}
		return newDriver(c)
	})
}

// newDriver validates cfg and returns a driver. Its errors wrap
// connect.ErrInvalidConfig.
func newDriver(cfg Config) (*driver, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	cfg.gateway = &gatewayBook{}
	return &driver{cfg: cfg, dial: Dial, handoff: handoffGrace, h3Wait: max(cfg.H3Retry, 0)}, nil
}

// Release stops the device reader and releases the packets it holds,
// leaving the device open and the driver usable: the next Run starts a new
// reader.
//
// When the device's Read can be ended, as connect.Device describes for a
// device with a ReadContext or SetReadDeadline method or a pollable File,
// Release ends the Read in progress and returns once the reader has
// exited, so the reader reads nothing the host sends afterwards. It waits
// for that up to a second. Packets that Read took as it was ended aren't
// released: the next Run on the same device sends them first. Any other
// device's reader exits only once its current Read returns, which closing
// the device makes it do.
func (d *driver) Release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pump != nil {
		d.pump.stop()
		d.released = d.pump
		d.pump = nil
	}
}

// Close stops the device reader, as Release does, and makes later Runs
// fail. A Run in progress ends with an error. Close always returns nil.
func (d *driver) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.Release()
	d.mu.Lock()
	d.released = nil
	d.mu.Unlock()
	return nil
}

// NetworkChanged forgets what the driver learned about the host's network:
// that HTTP/3 failed, how long to wait before moving back to it, and which
// gateway address answered.
func (d *driver) NetworkChanged() {
	d.cfg.gateway.forget()
	d.mu.Lock()
	d.h3Next = time.Time{}
	d.h3Wait = max(d.cfg.H3Retry, 0)
	d.mu.Unlock()
}

// Run opens one session and forwards packets between it and dev until
// either side fails. It tries HTTP/3 first unless configured otherwise, and
// HTTP/2 when HTTP/3 fails or the provider refuses it with 503, which it
// does when the path can't carry its inner MTU probe. A 401 or 403 returns
// an error wrapping connect.ErrCredentialRefused, which the Client answers
// by refetching the credential, and a 400 with a galactic-contract-versions
// header returns an error wrapping connect.ErrIncompatibleContract.
//
// A tunnel that fell back to HTTP/2 tries HTTP/3 again after
// Config.H3Retry. When the provider admits the HTTP/3 session, Run moves
// the packet loop onto it and closes the HTTP/2 session, without a
// reconnect: it reports the tunnel up on the preferred path with the
// network the new session assigned. The provider allows one session per
// connector and ends the HTTP/2 session as it admits the new one, so if
// HTTP/3 then fails, as it does when the path can't carry the MTU probe, Run
// returns and the Client reconnects. If the HTTP/2 session ends and the
// HTTP/3 session doesn't follow within a few seconds, Run gives up the
// attempt and returns.
//
// Each move back asks r for a fresh credential when r implements
// connect.CredentialFetcher, as the Client's does, and otherwise uses cred.
// A move back that fails while the HTTP/2 session still works leaves that
// session running: a 401 or 403, or a credential r couldn't supply, backs
// off as an HTTP/3 failure does, and a 503 with a Retry-After schedules the
// next attempt after that delay without lengthening the backoff. Only once
// the HTTP/2 session has ended too does a 401 or 403 end Run with an error
// wrapping connect.ErrCredentialRefused, unless r is a connect.RefusalPolicy
// that counts the refusal as final, as the Client does a Connector key's
// 403: that refusal ends Run at once.
//
// When the provider ends a session with a SESSION_END capsule, Run returns a
// *connect.SessionEndedError with its reason, except where a move treats an
// end of the old session as part of the handoff.
//
// Failed HTTP/3 attempts back off, across reconnects, up to 15 minutes.
// With HTTPAuto, a reconnect inside the current backoff window goes
// straight to HTTP/2 instead of waiting for HTTP/3 to fail again, and
// relies on the move back to return to HTTP/3. An HTTP/3 session that
// comes up starts the backoff over. A 503 with a Retry-After doesn't count
// as an HTTP/3 failure: the provider is still releasing the connector's
// previous session, and the Client's next attempt, after the delay, tries
// HTTP/3 first again.
//
// Run reads dev through the driver's device reader, which it keeps for the
// next Run when dev is the same device. Devices are compared with ==, so
// pass the same pointer each time; a device whose dynamic value isn't
// comparable, such as a struct holding a slice, counts as a new device on
// every Run, and a packet read during a reconnect may then be lost.
//
// Run returns only after every goroutine it started has stopped, so it
// uses neither r nor dev afterwards. A dev.Write that never returns
// therefore keeps Run from returning.
func (d *driver) Run(ctx context.Context, dev connect.Device, cred connect.Credential, clientID string, r connect.Reporter) error {
	token, ok := cred.(connect.BearerToken)
	if !ok || token == "" {
		return fmt.Errorf("masque: need a non-empty connect.BearerToken credential, got %T", cred)
	}
	if dev == nil {
		return errors.New("masque: a device is required")
	}
	pump, err := d.pumpFor(dev)
	if err != nil {
		return err
	}
	log := r.Logger()
	if d.cfg.insecureSkipVerify {
		log.Warn("certificate verification is off: InsecureSkipVerifyForTesting is for tests only")
	}
	cfg := d.cfg
	if clientID != "" {
		cfg = cfg.withClientID(clientID)
	}
	sess, fallback, err := d.connect(ctx, cfg, string(token), log)
	if err != nil {
		return err
	}
	if sess.HTTP() == HTTPH3 {
		d.h3Up()
	}
	path := connect.Path{Transport: string(sess.HTTP()), Fallback: fallback}
	countDrops(sess, r)
	reported := sess.Network() // the one snapshot the caller is told; forward compares later updates with it
	r.Up(reported, path)
	moveBack := fallback && cfg.HTTP == HTTPAuto && cfg.H3Retry > 0
	return d.forward(ctx, cfg, sess, reported, path, pump, moveBackToken(r, token), moveBack, r)
}

// credentialFetchError is a failure to get a credential for a move back to
// HTTP/3. Its text can hold the credential source's diagnostic, so the
// driver doesn't log it.
type credentialFetchError struct{ err error }

func (e *credentialFetchError) Error() string {
	return "masque: getting a credential to move back to HTTP/3: " + e.err.Error()
}

func (e *credentialFetchError) Unwrap() error { return e.err }

// moveBackToken returns the function that gives the bearer token for each
// move back to HTTP/3. It asks r for a fresh credential when r is a
// connect.CredentialFetcher, so a short-lived credential that expired since
// Run began isn't sent, and otherwise returns first.
func moveBackToken(r connect.Reporter, first connect.BearerToken) func(context.Context) (string, error) {
	f, ok := r.(connect.CredentialFetcher)
	if !ok {
		return func(context.Context) (string, error) { return string(first), nil }
	}
	return func(ctx context.Context) (string, error) {
		cred, err := f.Credential(ctx)
		if err != nil {
			return "", &credentialFetchError{err: err}
		}
		token, ok := cred.(connect.BearerToken)
		if !ok || token == "" {
			return "", &credentialFetchError{err: fmt.Errorf("need a non-empty connect.BearerToken credential, got %T", cred)}
		}
		return string(token), nil
	}
}

// countDrops has s count the received packets it drops through r.
func countDrops(s Session, r connect.Reporter) {
	if dc, ok := s.(dropReporter); ok {
		dc.setDropCounter(r.Dropped)
	}
}

// connect opens a session on the first HTTP version that admits it. fallback
// is true when HTTP/3 was tried, or skipped while it backs off, and HTTP/2
// used instead. Both versions dial from one resolution of the gateway, and
// HTTP/2 tries first the address HTTP/3 reached.
func (d *driver) connect(ctx context.Context, cfg Config, token string, log *slog.Logger) (Session, bool, error) {
	cfg.gateway.newCycle()
	versions := []HTTP{HTTPH3, HTTPH2}
	skipped := false
	switch cfg.HTTP {
	case HTTPH3:
		versions = []HTTP{HTTPH3}
	case HTTPH2:
		versions = []HTTP{HTTPH2}
	default:
		if wait := d.h3Backoff(); wait > 0 {
			// HTTP/3 failed recently; the move back tries it again.
			log.Info("skipping HTTP/3 while it backs off", "retry_in", wait)
			versions = []HTTP{HTTPH2}
			skipped = true
		}
	}
	var lastErr error
	for i, h := range versions {
		sess, err := d.dial(ctx, cfg, h, token)
		if err == nil {
			return sess, i > 0 || skipped, nil
		}
		lastErr = err
		if se, ok := errors.AsType[*StatusError](err); ok {
			if ierr := se.incompatibleContract(); ierr != nil {
				// The provider doesn't support this contract version;
				// another HTTP version won't change that.
				return nil, false, ierr
			}
			switch se.Code {
			case http.StatusUnauthorized, http.StatusForbidden:
				// Expired (401), or rotated, disabled or retired (403):
				// the Client decides, after one refetch.
				return nil, false, fmt.Errorf("%w: %w", connect.ErrCredentialRefused, err)
			case http.StatusBadRequest, http.StatusNotFound, http.StatusMisdirectedRequest:
				// A configuration problem; another HTTP version won't help.
				return nil, false, err
			}
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if h == HTTPH3 && cfg.HTTP == HTTPAuto && !retryLater(err) {
			d.h3Missed()
		}
		log.Info("HTTP version failed", "http", h, "err", err)
	}
	return nil, false, lastErr
}

// retryLater reports whether err is a 503 with a Retry-After, which the
// provider sends while it still holds the connector's previous session. That
// says nothing about the HTTP/3 path: HTTP/2 gets the same answer until the
// delay passes, so the attempt after the delay should try HTTP/3 again
// rather than skip it. HTTP/2 is still tried at once, in case the refusal
// was about HTTP/3 after all.
func retryLater(err error) bool {
	se, ok := errors.AsType[*StatusError](err)
	return ok && se.Code == http.StatusServiceUnavailable && se.RetryAfter() > 0
}

// h3Up starts the HTTP/3 retry backoff over: an HTTP/3 session is up.
func (d *driver) h3Up() {
	d.mu.Lock()
	d.h3Wait = max(d.cfg.H3Retry, 0)
	d.h3Next = time.Time{}
	d.mu.Unlock()
}

// h3Missed records that HTTP/3 failed on connect: it isn't tried again
// until the current wait has passed, or 30 seconds when moving back is off.
func (d *driver) h3Missed() {
	d.mu.Lock()
	skip := d.h3Wait
	if skip <= 0 {
		skip = defaultH3Retry
	}
	d.h3Next = time.Now().Add(skip)
	d.mu.Unlock()
}

// h3Backoff is how long HTTP/3 still backs off after its last failure, or
// zero.
func (d *driver) h3Backoff() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.h3Next.IsZero() {
		return 0
	}
	return max(time.Until(d.h3Next), 0)
}

// nextH3Wait is the wait before the next attempt to move back to HTTP/3.
func (d *driver) nextH3Wait() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.h3Wait
}

// h3Failed doubles the wait before the next attempt, up to 15 minutes or
// Config.H3Retry if that is longer, and returns it.
func (d *driver) h3Failed() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.h3Wait = min(max(d.h3Wait, d.cfg.H3Retry)*2, max(maxH3Retry, d.cfg.H3Retry))
	d.h3Next = time.Now().Add(d.h3Wait)
	return d.h3Wait
}

// active is the session packets currently go through.
type active struct {
	sess Session
}

// sessionEnd reports that reading from or writing to sess failed. device is
// true when the device, not the session, failed.
type sessionEnd struct {
	sess   Session
	err    error
	device bool
}

// upgrade is the outcome of one attempt to move back to HTTP/3.
type upgrade struct {
	sess Session
	err  error
}

// credentialRefused reports whether err is a provider's 401 or 403.
func credentialRefused(err error) bool {
	se, ok := errors.AsType[*StatusError](err)
	return ok && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden)
}

// finalRefusal reports whether r, when it is a connect.RefusalPolicy, counts
// the credential refusal err as final.
func finalRefusal(r connect.Reporter, err error) bool {
	rp, ok := r.(connect.RefusalPolicy)
	se, isStatus := errors.AsType[*StatusError](err)
	return ok && isStatus && rp.FinalRefusal(se.Code)
}

// endsRun reports whether err is a session the provider ended with a reason
// that ends the Run whether or not a move is in progress: another client
// took over the connector (1), or the credential was retired (2).
func endsRun(err error) bool {
	se, ok := errors.AsType[*connect.SessionEndedError](err)
	return ok && (se.Reason == connect.EndReplaced || se.Reason == connect.EndCredential)
}

// forward moves packets both ways through the current session until it
// fails, ctx ends, or the device fails. With moveBack it tries HTTP/3 on a
// timer and, once a session is admitted, moves the packet loop onto it. It
// returns once every goroutine it started has stopped.
//
// Each time the current session's network changes, forward reports Up again
// with the session's network and path, so the caller can apply it.
func (d *driver) forward(ctx context.Context, cfg Config, first Session, reported connect.Network, path connect.Path, pump *devicePump, token func(context.Context) (string, error), moveBack bool, r connect.Reporter) error {
	ctx, cancel := context.WithCancel(ctx)
	var cur atomic.Pointer[active]
	cur.Store(&active{sess: first})
	var wg sync.WaitGroup
	defer func() {
		cancel()
		_ = cur.Load().sess.Close()
		wg.Wait()
	}()

	ends := make(chan sessionEnd)
	report := func(e sessionEnd) {
		select {
		case ends <- e:
		case <-ctx.Done():
		}
	}
	read := func(s Session) {
		wg.Go(func() {
			device, err := receive(s, pump.dev, r)
			report(sessionEnd{sess: s, err: err, device: device})
		})
	}
	swapped := make(chan struct{}, 1)
	read(first)
	wg.Go(func() { send(ctx, pump, &cur, swapped, report, r) })

	log := r.Logger()
	var (
		retry     *time.Timer
		retryC    <-chan time.Time
		grace     *time.Timer // runs while pending is set
		graceC    <-chan time.Time
		upgrades  = make(chan upgrade)
		upgrading bool
		pending   error // the HTTP/2 session ended while an upgrade ran
		missed    error // the last upgrade failed, at missedAt
		missedAt  time.Time
		updates   = networkUpdates(first) // signals each change of the current session's network
	)
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	if moveBack {
		wait := d.h3Backoff()
		if wait <= 0 {
			wait = d.nextH3Wait()
		}
		retry = time.NewTimer(wait)
		defer retry.Stop()
		retryC = retry.C
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case e := <-ends:
			if e.device {
				return e.err
			}
			if e.sess != cur.Load().sess {
				continue // a session this loop already replaced
			}
			if endsRun(e.err) {
				// Reasons 1 and 2 mean the same during a move: the run
				// ends, and the move with it.
				return e.err
			}
			if upgrading {
				// The provider ends the HTTP/2 session as it admits
				// the HTTP/3 one; wait briefly for the upgrade's outcome.
				if pending == nil {
					pending = e.err
					grace = time.NewTimer(d.handoff)
					graceC = grace.C
				}
				continue
			}
			if missed != nil && time.Since(missedAt) < d.handoff {
				// The provider admitted the HTTP/3 session, ending this
				// one, before HTTP/3 failed; the end arrived after the
				// failure did.
				return fmt.Errorf("masque: moving back to HTTP/3 failed after the provider ended the HTTP/2 session: %w (HTTP/3: %w)", e.err, missed)
			}
			return e.err

		case <-updates:
			sess := cur.Load().sess
			nw := sess.Network()
			if sameNetwork(nw, reported) {
				continue // an update that changed nothing the caller sees
			}
			reported = nw
			log.Info("provider updated the network", "network", nw.String())
			r.Up(nw, path)

		case <-graceC:
			// Returning cancels the attempt, and waits for it.
			return fmt.Errorf("masque: the HTTP/2 session ended while moving back to HTTP/3, and HTTP/3 didn't follow within %v: %w", d.handoff, pending)

		case <-retryC:
			retryC = nil
			upgrading = true
			cfg.gateway.newCycle()
			wg.Go(func() {
				// Each attempt gets the credential afresh: the one Run
				// started with may have expired since.
				var s Session
				tok, err := token(ctx)
				if err == nil {
					s, err = d.dial(ctx, cfg, HTTPH3, tok)
				}
				select {
				case upgrades <- upgrade{sess: s, err: err}:
				case <-ctx.Done():
					if s != nil {
						_ = s.Close()
					}
				}
			})

		case u := <-upgrades:
			upgrading = false
			if grace != nil {
				grace.Stop()
				grace, graceC = nil, nil
			}
			if u.err != nil {
				if endsRun(u.err) {
					// The new session ended with reason 1 or 2 before the
					// move completed: as on the old session, the run ends.
					return u.err
				}
				refused := credentialRefused(u.err)
				_, noCred := errors.AsType[*credentialFetchError](u.err)
				later := retryLater(u.err)
				if pending != nil {
					// The HTTP/2 session is gone too, so the run ends.
					if refused {
						// The Client must refetch the credential, which a
						// reconnect does.
						return fmt.Errorf("%w: moving back to HTTP/3: %w (the HTTP/2 session also ended: %w)", connect.ErrCredentialRefused, u.err, pending)
					}
					if !noCred && !later {
						d.h3Failed()
					}
					return fmt.Errorf("masque: moving back to HTTP/3 failed after the provider ended the HTTP/2 session: %w (HTTP/3: %w)", pending, u.err)
				}
				if refused && finalRefusal(r, u.err) {
					// The credential source counts this refusal as final,
					// as a Connector key does a 403: no later move or
					// reconnect can succeed, so the run ends.
					return fmt.Errorf("%w: moving back to HTTP/3: %w", connect.ErrCredentialRefused, u.err)
				}
				// The HTTP/2 session still works: keep it and try again
				// later.
				missed, missedAt = u.err, time.Now()
				var wait time.Duration
				switch {
				case later:
					// The provider is still releasing a session; that says
					// nothing about the HTTP/3 path, so the backoff stays.
					se, _ := errors.AsType[*StatusError](u.err) // retryLater found it
					wait = min(se.RetryAfter(), max(maxH3Retry, cfg.H3Retry))
					log.Info("HTTP/3 refused until later; staying on HTTP/2", "err", u.err, "retry_in", wait)
				case noCred:
					// The credential source's error can hold credential
					// material, so it isn't logged.
					wait = d.h3Failed()
					log.Warn("no credential to move back to HTTP/3; staying on HTTP/2", "retry_in", wait)
				case refused:
					wait = d.h3Failed()
					log.Warn("provider refused the credential for HTTP/3; staying on HTTP/2", "err", u.err, "retry_in", wait)
				default:
					wait = d.h3Failed()
					log.Info("HTTP/3 still unavailable; staying on HTTP/2", "err", u.err, "retry_in", wait)
				}
				retry.Reset(wait)
				retryC = retry.C
				continue
			}
			d.h3Up()
			countDrops(u.sess, r)
			old := cur.Swap(&active{sess: u.sess})
			select {
			case swapped <- struct{}{}:
			default:
			}
			read(u.sess)
			_ = old.sess.Close()
			pending = nil
			updates = networkUpdates(u.sess)
			path = connect.Path{Transport: string(u.sess.HTTP())}
			reported = u.sess.Network()
			log.Info("moved back to HTTP/3 without a reconnect")
			r.Up(reported, path)
		}
	}
}

// send writes each packet the pump reads through the current session until
// ctx ends or the device fails. A packet the session doesn't send is counted
// as dropped, not sent. A write error is reported against the session it
// happened on, so one that a newer session replaced is ignored. A packet
// that couldn't be sent goes to the session that replaces the failed one, or
// back to the pump for the next Run once ctx ends, so a reconnect loses no
// packet.
func send(ctx context.Context, pump *devicePump, cur *atomic.Pointer[active], swapped <-chan struct{}, report func(sessionEnd), r connect.Reporter) {
	icmpBuf := make([]byte, deviceOffset+maxPacket)
	for {
		var pkt []byte
		select {
		case pkt = <-pump.requeued:
		default:
			select {
			case <-ctx.Done():
				return
			case <-pump.done:
				report(sessionEnd{err: fmt.Errorf("device read: %w", pump.err), device: true})
				return
			case <-pump.stopped:
				report(sessionEnd{err: errDriverClosed, device: true})
				return
			case pkt = <-pump.packets:
			}
		}
		if ctx.Err() != nil {
			pump.unread(pkt)
			return
		}
		for {
			a := cur.Load()
			sent, icmp, err := a.sess.WritePacket(pkt)
			if err == nil {
				if sent {
					r.Sent(len(pkt))
				} else {
					// Outside the assigned prefix or the routes, out of
					// hop limit, or too big: the kernel's own link-local
					// traffic (router solicitations, MLD) and anything else
					// the provider would refuse.
					r.Dropped()
				}
				if len(icmp) > 0 {
					// An ICMP error for the packet's sender, such as
					// Packet Too Big.
					n := copy(icmpBuf[deviceOffset:], icmp)
					_, _ = pump.dev.Write([][]byte{icmpBuf[:deviceOffset+n]}, deviceOffset)
				}
				break
			}
			report(sessionEnd{sess: a.sess, err: fmt.Errorf("tunnel write: %w", err)})
			// Hold the packet for the session that replaces this one, or
			// for the next Run.
			select {
			case <-ctx.Done():
				pump.unread(pkt)
				return
			case <-swapped:
			}
		}
	}
}

// receive writes the packets s delivers to dev until either fails. device
// is true when the device failed. A session's own end, such as its
// SESSION_END, comes back unchanged inside the error, so the caller can
// tell the reason.
func receive(s Session, dev connect.Device, r connect.Reporter) (device bool, err error) {
	buf := make([]byte, deviceOffset+maxPacket)
	out := [][]byte{nil}
	for {
		n, err := s.ReadPacket(buf[deviceOffset:])
		if err != nil {
			return false, fmt.Errorf("tunnel read: %w", err)
		}
		out[0] = buf[:deviceOffset+n]
		if _, err := dev.Write(out, deviceOffset); err != nil {
			return true, fmt.Errorf("device write: %w", err)
		}
		r.Received(n)
	}
}

// sourcedFrom reports whether pkt is an IPv6 packet whose source address is
// inside prefix.
func sourcedFrom(pkt []byte, prefix netip.Prefix) bool {
	if len(pkt) < 40 || pkt[0]>>4 != 6 {
		return false
	}
	return prefix.Contains(netip.AddrFrom16([16]byte(pkt[8:24])))
}
