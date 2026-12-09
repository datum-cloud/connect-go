// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestH3DatagramReadFailsOnlyAfterTheStreamRead pins the quic-go behavior an
// HTTP/3 session's end relies on: a datagram read on a request stream fails
// only after a read of the stream itself has failed. The session's datagram
// reader waits for the stream's reader before it ends the session, because
// only the stream carries SESSION_END. If a quic-go upgrade lets a datagram
// read fail on its own, when the stream ends, is reset or its connection
// closes, this test fails.
//
// It runs a real quic-go HTTP/3 server and client. For each way a stream
// ends, the server ends it, and once the end has reached the client the test
// checks that a datagram read still blocks while nothing has read the
// stream's end. Then it reads the stream to its error and checks that the
// datagram read now fails. A quic-go that fails the datagram read early fails
// the first check whatever the timing; on a correct quic-go the checks pass
// whatever the timing, so the test doesn't flake.
func TestH3DatagramReadFailsOnlyAfterTheStreamRead(t *testing.T) {
	sessionEnd := rawCapsule(0x67616c02, []byte{0, 0})
	for _, test := range []struct {
		name string
		// end ends the session's stream from the server.
		end func(t *testing.T, str *http3.Stream, conn *quic.Conn)
		// endWritten is what the client's stream read gives before its error.
		endWritten []byte
		// connClosed is whether the end closes the connection, which the
		// client sees on its own. Otherwise data the server sends on a
		// second stream after the end tells the client the end is in.
		connClosed bool
	}{
		{
			name: "SESSION_END and FIN",
			end: func(t *testing.T, str *http3.Stream, _ *quic.Conn) {
				if _, err := str.Write(sessionEnd); err != nil {
					t.Fatal(err)
				}
				if err := str.Close(); err != nil {
					t.Fatal(err)
				}
			},
			endWritten: sessionEnd,
		},
		{
			name: "stream reset",
			end: func(_ *testing.T, str *http3.Stream, _ *quic.Conn) {
				str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			},
		},
		{
			name: "connection close",
			end: func(_ *testing.T, _ *http3.Stream, conn *quic.Conn) {
				_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
			},
			connClosed: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := startOrderH3(t)
			cl := h.dial(t)
			session := cl.open(t, "/session")
			srvSession := <-h.streams
			barrier := cl.open(t, "/barrier")
			srvBarrier := <-h.streams

			// Datagrams flow on the session, so a blocked read below is
			// blocked on the ordering, not on datagrams that never work.
			if err := srvSession.str.SendDatagram([]byte("probe")); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			got, err := session.ReceiveDatagram(ctx)
			cancel()
			if err != nil || string(got) != "probe" {
				t.Fatalf("ReceiveDatagram before the end = %q, %v", got, err)
			}

			test.end(t, srvSession.str, srvSession.conn)
			if test.connClosed {
				<-cl.qconn.Context().Done()
			} else {
				// The server queued the end before this byte, so it reaches
				// the client first.
				if _, err := srvBarrier.str.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				if _, err := barrier.Read(make([]byte, 1)); err != nil {
					t.Fatalf("barrier read: %v", err)
				}
			}

			ctx, cancel = context.WithTimeout(t.Context(), 200*time.Millisecond)
			got, err = session.ReceiveDatagram(ctx)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("ReceiveDatagram with the stream's end unread = %q, %v; want it to block until the stream read fails", got, err)
			}

			_ = session.SetReadDeadline(time.Now().Add(5 * time.Second))
			var read bytes.Buffer
			var streamErr error
			for buf := make([]byte, 1024); streamErr == nil; {
				var n int
				n, streamErr = session.Read(buf)
				read.Write(buf[:n])
			}
			if errors.Is(streamErr, os.ErrDeadlineExceeded) {
				t.Fatalf("the stream's read didn't end: %v", streamErr)
			}
			if !bytes.Equal(read.Bytes(), test.endWritten) {
				t.Errorf("the stream gave %x before its end, want %x", read.Bytes(), test.endWritten)
			}

			ctx, cancel = context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if got, err := session.ReceiveDatagram(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("ReceiveDatagram after the stream read failed with %v = %q, %v; want the stream's error", streamErr, got, err)
			}
		})
	}
}

// orderH3 is an HTTP/3 server whose Extended CONNECT requests are answered
// with 200 and then handed, with their connection, to the test on streams.
type orderH3 struct {
	addr    string
	tlsConf *tls.Config
	streams chan serverStream
}

type serverStream struct {
	str  *http3.Stream
	conn *quic.Conn
}

type connKey struct{}

func startOrderH3(t *testing.T) *orderH3 {
	t.Helper()
	cert, roots := testCert(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	h := &orderH3{
		addr: udp.LocalAddr().String(),
		tlsConf: &tls.Config{
			RootCAs:    roots,
			NextProtos: []string{http3.NextProtoH3},
			MinVersion: tls.VersionTLS13,
		},
		streams: make(chan serverStream, 2),
	}
	release := make(chan struct{})
	srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			str := w.(http3.HTTPStreamer).HTTPStream()
			h.streams <- serverStream{str: str, conn: r.Context().Value(connKey{}).(*quic.Conn)}
			<-release
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			_ = str.Close()
		}),
		EnableDatagrams: true,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{http3.NextProtoH3},
			MinVersion:   tls.VersionTLS13,
		},
		QUICConfig: &quic.Config{EnableDatagrams: true},
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() {
		close(release)
		_ = srv.Close()
		_ = udp.Close()
	})
	return h
}

// orderClient is the client side of one QUIC connection to an orderH3.
type orderClient struct {
	addr  string
	qconn *quic.Conn
	cc    *http3.ClientConn
}

func (h *orderH3) dial(t *testing.T) *orderClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	qconn, err := quic.DialAddr(ctx, h.addr, h.tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qconn.CloseWithError(0, "") })
	cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qconn)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("no SETTINGS from the server")
	}
	return &orderClient{addr: h.addr, qconn: qconn, cc: cc}
}

// open sends an Extended CONNECT request for path, as a session does, and
// returns its stream once the 200 is in.
func (c *orderClient) open(t *testing.T, path string) *http3.RequestStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	rstr, err := c.cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://"+c.addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Proto = "connect-ip"
	if err := rstr.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	rsp, err := rstr.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d", path, rsp.StatusCode)
	}
	return rstr
}
