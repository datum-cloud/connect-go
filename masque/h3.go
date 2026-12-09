// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// h3Carrier carries a tunnel's packets in HTTP Datagrams on an HTTP/3
// Extended CONNECT request stream (RFC 9220, RFC 9297). The capsules
// (address assignments, routes, SESSION_END) travel on the stream itself.
type h3Carrier struct {
	rstr  *http3.RequestStream
	qconn *quic.Conn
}

// contextIDZero is the context ID of IP packets, as a one-byte
// variable-length integer.
const contextIDZero = 0

func (c *h3Carrier) writeDatagram(pkt []byte) error {
	data := make([]byte, 0, 1+len(pkt))
	data = append(data, contextIDZero)
	data = append(data, pkt...)
	err := c.rstr.SendDatagram(data)
	if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return errPacketTooBig
	}
	return err
}

func (c *h3Carrier) close() error {
	c.rstr.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	err := c.rstr.Close()
	_ = c.qconn.CloseWithError(0, "")
	return err
}

// h3Timing is an HTTP/3 session's liveness: how long it may idle before a
// QUIC keep-alive goes out, and how long the provider may send nothing
// before the session ends. A variable so the conformance tests can shorten
// it.
var h3Timing = struct{ keepAlive, idle time.Duration }{10 * time.Second, 30 * time.Second}

// h3QUICConfig is the QUIC configuration of an HTTP/3 session. The
// keep-alive holds an idle session open, and the idle timeout ends one
// whose provider has gone silent.
func h3QUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: 1350,
		KeepAlivePeriod:   h3Timing.keepAlive,
		MaxIdleTimeout:    h3Timing.idle,
	}
}

func dialH3(ctx context.Context, cfg Config, credential string) (Session, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancelDial()
	qconn, err := quic.DialAddr(dialCtx, cfg.Endpoint, cfg.tlsConfig(http3.NextProtoH3), h3QUICConfig())
	if err != nil {
		return nil, fmt.Errorf("masque: QUIC dial %s: %w", cfg.Endpoint, err)
	}
	if d := qconn.ConnectionState().SupportsDatagrams; !d.Local || !d.Remote {
		_ = qconn.CloseWithError(0, "")
		return nil, errors.New("masque: the QUIC connection needs datagram support")
	}
	cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qconn)

	// The request context lives as long as the session, not the dial.
	sessCtx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(sessCtx, http.MethodConnect, cfg.requestURL(), nil)
	if err != nil {
		cancel(err)
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("masque: request: %w", err)
	}
	req.Proto = "connect-ip"
	req.Host = cfg.Authority
	for k, v := range cfg.requestHeader(credential) {
		req.Header.Set(k, v)
	}

	// DialTimeout bounds the request too: waiting for the provider's
	// settings and response. Only the dial's deadline ends it, not the
	// session's lifetime, so the hook is stopped once the response is in.
	stopBound := context.AfterFunc(dialCtx, func() {
		cancel(dialCtx.Err())
		_ = qconn.CloseWithError(0, "")
	})
	rstr, rsp, err := openH3Stream(dialCtx, cc, req)
	timedOut := !stopBound()
	if err == nil && timedOut {
		err = dialCtx.Err()
	}
	if err != nil {
		cancel(err)
		_ = qconn.CloseWithError(0, "")
		if rsp != nil {
			return nil, newStatusError(HTTPH3, rsp.StatusCode, rsp.Header)
		}
		if timedOut && ctx.Err() == nil {
			return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/3: no response within %s: %w", cfg.DialTimeout, dialCtx.Err())
		}
		return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/3: %w", err)
	}

	t := newTunnel(sessCtx, HTTPH3, &h3Carrier{rstr: rstr, qconn: qconn}, cfg.AssignmentPolicy)
	context.AfterFunc(t.ctx, func() { cancel(nil) })
	var stream io.Reader = rstr
	var datagrams datagramSource = rstr
	if cfg.h3Readers != nil {
		stream, datagrams = cfg.h3Readers.wrap(t, stream, datagrams)
	}
	go t.readCapsules(newCapsuleReader(stream))
	go t.readH3Datagrams(datagrams)
	if err := t.awaitNetwork(ctx); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

// openH3Stream waits for the provider's settings, sends req on a new request
// stream and reads the response. The response is returned, with an error,
// when its status isn't 2xx.
func openH3Stream(ctx context.Context, cc *http3.ClientConn, req *http.Request) (*http3.RequestStream, *http.Response, error) {
	select {
	case <-ctx.Done():
		return nil, nil, context.Cause(ctx)
	case <-cc.Context().Done():
		return nil, nil, context.Cause(cc.Context())
	case <-cc.ReceivedSettings():
	}
	settings := cc.Settings()
	if !settings.EnableExtendedConnect {
		return nil, nil, errors.New("the provider doesn't enable Extended CONNECT")
	}
	if !settings.EnableDatagrams {
		return nil, nil, errors.New("the provider doesn't enable HTTP Datagrams")
	}
	rstr, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("open the request stream: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			rstr.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			rstr.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
		}
	}()
	if err := rstr.SendRequestHeader(req); err != nil {
		return nil, nil, fmt.Errorf("send the request: %w", err)
	}
	rsp, err := rstr.ReadResponse()
	if err != nil {
		return nil, nil, fmt.Errorf("read the response: %w", err)
	}
	if rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		return nil, rsp, fmt.Errorf("the provider responded with %d", rsp.StatusCode)
	}
	keep = true
	return rstr, rsp, nil
}

// datagramSource is the part of an HTTP/3 request stream the tunnel receives
// HTTP Datagrams from.
type datagramSource interface {
	ReceiveDatagram(ctx context.Context) ([]byte, error)
}

// h3ReaderHook wraps an HTTP/3 session's stream and datagram source before
// the tunnel's readers read them. Only tests set one, to decide which reader
// learns first that the session's stream ended.
type h3ReaderHook struct {
	wrap func(t *tunnel, stream io.Reader, datagrams datagramSource) (io.Reader, datagramSource)
}

// readH3Datagrams hands the session's HTTP Datagrams to the tunnel until the
// session ends. A datagram that isn't well formed is dropped.
func (t *tunnel) readH3Datagrams(src datagramSource) {
	for {
		data, err := src.ReceiveDatagram(t.ctx)
		if err != nil {
			t.failDatagram(err)
			return
		}
		id, pkt, err := parseDatagram(data)
		if err != nil {
			continue
		}
		t.inbound(id, pkt)
	}
}

// failDatagram ends the session on a failed datagram read once the stream's
// reader returns. Over HTTP/3 a datagram read fails only after the stream's
// read has: the provider's SESSION_END arrives on the stream, possibly with
// its end, so the stream's reader alone can say why the session ended. Waiting
// for it keeps the session's ended-with reason instead of reporting the end of
// the stream as a broken session. TestH3DatagramReadFailsOnlyAfterTheStreamRead
// checks that quic-go keeps this order.
func (t *tunnel) failDatagram(err error) {
	select {
	case <-t.capsulesDone:
		t.fail(err)
	case <-t.done:
	}
}
