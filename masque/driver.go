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
type dialFunc func(ctx context.Context, cfg Config, transport Transport, token string) (Session, error)

// driver is the MASQUE CONNECT-IP tunnel that a connect.Client runs; the
// Client builds it from its masque.Config. One driver serves one Client,
// whose Runs never overlap: it keeps the HTTP/3 retry backoff and the
// device reader across Runs.
//
// The driver reads the device from one goroutine of its own, which
// outlives each Run so that packets read during a reconnect reach the next
// Run instead of being dropped. The Client calls Release once its own Run
// returns, to stop that reader; the device itself stays open and is the
// caller's to close. Release frees the reader of a packetio.Device at once.
type driver struct {
	cfg     Config
	dial    dialFunc
	handoff time.Duration // handoffGrace; shorter in tests

	mu     sync.Mutex
	h3Wait time.Duration // the wait before the next move back to HTTP/3
	h3Next time.Time     // HTTP/3 failed; don't try it again before this
	pump   *devicePump   // reads the device across Runs
	closed bool
}

var _ connect.Driver = (*driver)(nil)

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
	return &driver{cfg: cfg, dial: Dial, handoff: handoffGrace, h3Wait: cfg.H3Retry}, nil
}

// Release stops the device reader and releases the packets it holds,
// leaving the device open and the driver usable: the next Run starts a new
// reader. A reader blocked in a device Read exits once that Read returns,
// which closing the device makes it do; a device with a ReadContext method,
// such as a packetio.Device, is released at once.
func (d *driver) Release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pump != nil {
		d.pump.stop()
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
	return nil
}

// Run opens one session and forwards packets between it and dev until
// either side fails. It tries HTTP/3 first unless configured otherwise, and
// HTTP/2 when HTTP/3 fails or the provider refuses it with 503, which it
// does when the path can't carry its inner MTU probe. A 401 or 403 returns
// an error wrapping connect.ErrCredentialRefused, which the Client answers
// by refetching the credential.
//
// A tunnel that fell back to HTTP/2 tries HTTP/3 again after
// Config.H3Retry. When the provider admits the HTTP/3 session, Run moves
// the packet loop onto it and closes the HTTP/2 session, without a
// reconnect: it reports the tunnel up on the preferred path and keeps the
// same address. The provider allows one session per connector and ends the
// HTTP/2 session as it admits the new one, so if HTTP/3 then fails, as it
// does when the path can't carry the MTU probe, Run returns and the Client
// reconnects. If the HTTP/2 session ends and the HTTP/3 session doesn't
// follow within a few seconds, Run gives up the attempt and returns. A 401
// or 403 on the move back also ends Run with an error wrapping
// connect.ErrCredentialRefused.
//
// Failed HTTP/3 attempts back off, across reconnects, up to 15 minutes.
// With TransportAuto, a reconnect inside the current backoff window goes
// straight to HTTP/2 instead of waiting for HTTP/3 to fail again, and
// relies on the move back to return to HTTP/3. An HTTP/3 session that
// comes up starts the backoff over.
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
func (d *driver) Run(ctx context.Context, dev connect.Device, cred connect.Credential, r connect.Reporter) error {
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
	sess, fallback, err := d.connect(ctx, string(token), log)
	if err != nil {
		return err
	}
	if sess.Transport() == TransportH3 {
		d.h3Up()
	}
	path := connect.Path{Transport: string(sess.Transport()), Fallback: fallback}
	r.Up(sess.Network(), path)
	moveBack := fallback && d.cfg.Transport == TransportAuto && d.cfg.H3Retry > 0
	return d.forward(ctx, sess, path, pump, string(token), moveBack, r)
}

// connect opens a session on the first transport that admits it. fallback
// is true when HTTP/3 was tried, or skipped while it backs off, and HTTP/2
// used instead.
func (d *driver) connect(ctx context.Context, token string, log *slog.Logger) (Session, bool, error) {
	transports := []Transport{TransportH3, TransportH2}
	skipped := false
	switch d.cfg.Transport {
	case TransportH3:
		transports = []Transport{TransportH3}
	case TransportH2:
		transports = []Transport{TransportH2}
	default:
		if wait := d.h3Backoff(); wait > 0 {
			// HTTP/3 failed recently; the move back tries it again.
			log.Info("skipping HTTP/3 while it backs off", "retry_in", wait)
			transports = []Transport{TransportH2}
			skipped = true
		}
	}
	var lastErr error
	for i, t := range transports {
		sess, err := d.dial(ctx, d.cfg, t, token)
		if err == nil {
			return sess, i > 0 || skipped, nil
		}
		lastErr = err
		if se, ok := errors.AsType[*StatusError](err); ok {
			switch se.Code {
			case http.StatusUnauthorized, http.StatusForbidden:
				// Expired (401), or rotated, disabled or retired (403):
				// the Client decides, after one refetch.
				return nil, false, fmt.Errorf("%w: %w", connect.ErrCredentialRefused, err)
			case http.StatusBadRequest, http.StatusNotFound, http.StatusMisdirectedRequest:
				// A configuration problem; another transport won't help.
				return nil, false, err
			}
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if t == TransportH3 && d.cfg.Transport == TransportAuto {
			d.h3Missed()
		}
		log.Info("transport failed", "transport", t, "err", err)
	}
	return nil, false, lastErr
}

// h3Up starts the HTTP/3 retry backoff over: an HTTP/3 session is up.
func (d *driver) h3Up() {
	d.mu.Lock()
	d.h3Wait = d.cfg.H3Retry
	d.h3Next = time.Time{}
	d.mu.Unlock()
}

// h3Missed records that HTTP/3 failed on connect: it isn't tried again
// until the current wait has passed.
func (d *driver) h3Missed() {
	d.mu.Lock()
	d.h3Next = time.Now().Add(d.h3Wait)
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

// h3Failed doubles the wait before the next attempt and returns it.
func (d *driver) h3Failed() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.h3Wait = min(max(d.h3Wait, d.cfg.H3Retry)*2, maxH3Retry)
	d.h3Next = time.Now().Add(d.h3Wait)
	return d.h3Wait
}

// active is the session packets currently go through, with the prefix its
// sources must come from.
type active struct {
	sess   Session
	prefix netip.Prefix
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

// forward moves packets both ways through the current session until it
// fails, ctx ends, or the device fails. With moveBack it tries HTTP/3 on a
// timer and, once a session is admitted, moves the packet loop onto it. It
// returns once every goroutine it started has stopped.
//
// When the current session adds routes that arrived after it was reported,
// forward reports Up again with the session's network and path, so the
// caller can install them.
func (d *driver) forward(ctx context.Context, first Session, path connect.Path, pump *devicePump, token string, moveBack bool, r connect.Reporter) error {
	ctx, cancel := context.WithCancel(ctx)
	var cur atomic.Pointer[active]
	cur.Store(&active{sess: first, prefix: first.Network().Prefix})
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
		updates   = networkUpdates(first) // closes when the current session adds late routes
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
			if errors.Is(e.err, errNetworkChanged) {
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
			updates = nil // a session adds late routes at most once
			sess := cur.Load().sess
			log.Info("provider advertised routes after the session came up", "routes", sess.Network().Routes)
			r.Up(sess.Network(), path)

		case <-graceC:
			// Returning cancels the attempt, and waits for it.
			return fmt.Errorf("masque: the HTTP/2 session ended while moving back to HTTP/3, and HTTP/3 didn't follow within %v: %w", d.handoff, pending)

		case <-retryC:
			retryC = nil
			upgrading = true
			wg.Go(func() {
				s, err := d.dial(ctx, d.cfg, TransportH3, token)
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
				if credentialRefused(u.err) {
					// Not a path problem: the Client must refetch the
					// credential, which a reconnect does.
					if pending != nil {
						return fmt.Errorf("%w: moving back to HTTP/3: %w (the HTTP/2 session also ended: %w)", connect.ErrCredentialRefused, u.err, pending)
					}
					return fmt.Errorf("%w: moving back to HTTP/3: %w", connect.ErrCredentialRefused, u.err)
				}
				wait := d.h3Failed()
				if pending != nil {
					return fmt.Errorf("masque: moving back to HTTP/3 failed after the provider ended the HTTP/2 session: %w (HTTP/3: %w)", pending, u.err)
				}
				missed, missedAt = u.err, time.Now()
				log.Info("HTTP/3 still unavailable; staying on HTTP/2", "err", u.err, "retry_in", wait)
				retry.Reset(wait)
				retryC = retry.C
				continue
			}
			d.h3Up()
			old := cur.Swap(&active{sess: u.sess, prefix: u.sess.Network().Prefix})
			select {
			case swapped <- struct{}{}:
			default:
			}
			read(u.sess)
			_ = old.sess.Close()
			pending = nil
			updates = networkUpdates(u.sess)
			path = connect.Path{Transport: string(u.sess.Transport())}
			log.Info("moved back to HTTP/3 without a reconnect")
			r.Up(u.sess.Network(), path)
		}
	}
}

// send writes each packet the pump reads through the current session until
// ctx ends or the device fails. A write error is reported against the
// session it happened on, so one that a newer session replaced is ignored.
// A packet that couldn't be sent goes to the session that replaces the
// failed one, or back to the pump for the next Run once ctx ends, so a
// reconnect loses no packet.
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
			if !sourcedFrom(pkt, a.prefix) {
				// The kernel's own link-local traffic (router
				// solicitations, MLD) and anything else the provider
				// would refuse.
				r.Dropped()
				break
			}
			icmp, err := a.sess.WritePacket(pkt)
			if err == nil {
				r.Sent(len(pkt))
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
// is true when the device failed.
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
