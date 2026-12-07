// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2Peer is the provider's end of a raw HTTP/2 connection, for tests that
// need it to misbehave.
type h2Peer struct {
	conn net.Conn
	fr   *http2.Framer
}

// h2Conns connects a client conn to a peer over loopback TCP, so a peer
// that stops reading fills real socket buffers.
func h2Conns(t *testing.T) (net.Conn, *h2Peer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := <-accepted
	if srv == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = srv.Close()
	})
	fr := http2.NewFramer(srv, srv)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	return client, &h2Peer{conn: srv, fr: fr}
}

// accept reads the client's preface, sends settings enabling Extended
// CONNECT plus extra, and reads until the request headers.
func (p *h2Peer) accept(extra ...http2.Setting) error {
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(p.conn, preface); err != nil {
		return err
	}
	if string(preface) != http2.ClientPreface {
		return fmt.Errorf("preface %q", preface)
	}
	settings := append([]http2.Setting{{ID: http2.SettingEnableConnectProtocol, Val: 1}}, extra...)
	if err := p.fr.WriteSettings(settings...); err != nil {
		return err
	}
	for {
		f, err := p.fr.ReadFrame()
		if err != nil {
			return err
		}
		if _, ok := f.(*http2.MetaHeadersFrame); ok {
			return nil
		}
	}
}

// respond sends response headers with status on the stream.
func (p *h2Peer) respond(status int) error {
	var block bytes.Buffer
	if err := hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)}); err != nil {
		return err
	}
	return p.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: h2StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
}

// serve reads frames until the connection ends, answering PINGs when ack
// and handing DATA payloads to data, if set.
func (p *h2Peer) serve(ack bool, data chan<- []byte) {
	for {
		f, err := p.fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.PingFrame:
			if ack && !f.IsAck() {
				_ = p.fr.WritePing(true, f.Data)
			}
		case *http2.DataFrame:
			if data != nil && len(f.Data()) > 0 {
				data <- bytes.Clone(f.Data())
			}
		}
	}
}

// testTiming keeps the liveness check out of the way.
var testTiming = h2Timing{ping: time.Hour, idle: time.Hour, write: time.Hour}

// openTestStream opens a stream to a peer that accepts it with settings
// extra and answers 200; after the response the peer is the caller's.
func openTestStream(t *testing.T, ctx context.Context, timing h2Timing, extra ...http2.Setting) (*h2Stream, *h2Peer) {
	t.Helper()
	client, peer := h2Conns(t)
	peerErr := make(chan error, 1)
	go func() {
		err := peer.accept(extra...)
		if err == nil {
			err = peer.respond(200)
		}
		peerErr <- err
	}()
	s, status, _, err := openH2Stream(ctx, client, "connect-ip", "example.test", templatePath, nil, timing)
	if err != nil {
		t.Fatalf("openH2Stream: %v", err)
	}
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
	if err := <-peerErr; err != nil {
		t.Fatalf("peer: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, peer
}

// waitErr waits up to d for a result on ch.
func waitErr(t *testing.T, ch <-chan error, d time.Duration, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(d):
		t.Fatalf("%s didn't return within %s", what, d)
		return nil
	}
}

func TestH2SendCreditTimeout(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	stream := &h2Stream{
		conn:          conn,
		connWin:       65535,
		windowChanged: make(chan struct{}),
		done:          make(chan struct{}),
		writeTimeout:  20 * time.Millisecond,
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := stream.Write([]byte("packet"))
		wrote <- err
	}()
	if err := waitErr(t, wrote, time.Second, "Write"); !errors.Is(err, errH2FlowControlTimeout) {
		t.Fatalf("Write: %v, want send credit timeout", err)
	}
	select {
	case <-stream.done:
	default:
		t.Fatal("stream still open after timeout")
	}
}

// stalledWrite opens a stream to a peer that grants a large window and
// then stops reading, and starts a Write large enough to fill the socket.
func stalledWrite(t *testing.T, timing h2Timing) (*h2Stream, <-chan error) {
	t.Helper()
	s, peer := openTestStream(t, t.Context(), timing,
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1<<31 - 1})
	if err := peer.fr.WriteWindowUpdate(0, 1<<31-1-65535); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := s.Write(make([]byte, 64<<20))
		wrote <- err
	}()
	return s, wrote
}

func TestH2CloseReturnsWhenPeerStopsReading(t *testing.T) {
	s, wrote := stalledWrite(t, testTiming)
	select {
	case err := <-wrote:
		t.Fatalf("Write returned %v before the socket filled", err)
	case <-time.After(300 * time.Millisecond):
	}

	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- s.Close() }()
	if err := waitErr(t, closed, 5*time.Second, "Close"); err != nil {
		t.Errorf("Close: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Close took %s, want under 1s", d)
	}
	if err := waitErr(t, wrote, time.Second, "the stuck Write"); err == nil {
		t.Error("the stuck Write succeeded after Close")
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestH2WriteTimeout(t *testing.T) {
	timing := testTiming
	timing.write = 200 * time.Millisecond
	s, wrote := stalledWrite(t, timing)
	if err := waitErr(t, wrote, 5*time.Second, "the stuck Write"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Write: %v, want a deadline error", err)
	}
	if _, err := s.Read(make([]byte, 1)); err == nil {
		t.Error("Read succeeded on a failed stream")
	}
}

func TestH2InvalidSettings(t *testing.T) {
	invalid := []http2.Setting{
		{ID: http2.SettingMaxFrameSize, Val: 0},
		{ID: http2.SettingMaxFrameSize, Val: 1 << 24},
		{ID: http2.SettingInitialWindowSize, Val: 1 << 31},
		{ID: http2.SettingEnablePush, Val: 2},
	}
	for _, st := range invalid {
		t.Run("handshake/"+st.String(), func(t *testing.T) {
			client, peer := h2Conns(t)
			go func() { _ = peer.accept(st) }()
			_, _, _, err := openH2Stream(t.Context(), client, "connect-ip", "example.test", templatePath, nil, testTiming)
			if _, ok := errors.AsType[http2.ConnectionError](err); !ok {
				t.Errorf("openH2Stream: %v, want a connection error", err)
			}
		})
		t.Run("open/"+st.String(), func(t *testing.T) {
			s, peer := openTestStream(t, t.Context(), testTiming)
			if err := peer.fr.WriteSettings(st); err != nil {
				t.Fatal(err)
			}
			_, err := s.Read(make([]byte, 1))
			if _, ok := errors.AsType[http2.ConnectionError](err); !ok {
				t.Errorf("Read: %v, want a connection error", err)
			}
		})
	}
}

func TestH2MaxFrameSizeApplies(t *testing.T) {
	s, _ := openTestStream(t, t.Context(), testTiming, http2.Setting{ID: http2.SettingMaxFrameSize, Val: 1 << 20})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxFrame != 1<<20 {
		t.Errorf("maxFrame = %d, want %d", s.maxFrame, 1<<20)
	}
}

func TestH2SilentPeerFailsStream(t *testing.T) {
	timing := h2Timing{ping: 20 * time.Millisecond, idle: 200 * time.Millisecond, write: time.Second}
	s, peer := openTestStream(t, t.Context(), timing)
	go peer.serve(false, nil)

	read := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 1))
		read <- err
	}()
	if err := waitErr(t, read, 3*time.Second, "Read on a silent peer"); !errors.Is(err, errH2Idle) {
		t.Errorf("Read: %v, want %v", err, errH2Idle)
	}
}

func TestH2PingsKeepStreamAlive(t *testing.T) {
	timing := h2Timing{ping: 20 * time.Millisecond, idle: 200 * time.Millisecond, write: time.Second}
	s, peer := openTestStream(t, t.Context(), timing)
	go peer.serve(true, nil)

	time.Sleep(4 * timing.idle)
	s.mu.Lock()
	err := s.err
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("stream failed with a responsive peer: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case <-s.done:
	default:
		t.Error("Close didn't end the stream")
	}
}

func TestH2HandshakeContext(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		want error
	}{
		{"cancelled during", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(t.Context())
			time.AfterFunc(100*time.Millisecond, cancel)
			return ctx, cancel
		}, context.Canceled},
		{"deadline", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(t.Context(), 100*time.Millisecond)
		}, context.DeadlineExceeded},
		{"cancelled before", func() (context.Context, context.CancelFunc) {
			return cancelled, func() {}
		}, context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, peer := h2Conns(t)
			go func() { _, _ = io.Copy(io.Discard, peer.conn) }() // never answers
			ctx, cancel := tt.ctx()
			defer cancel()
			start := time.Now()
			_, _, _, err := openH2Stream(ctx, client, "connect-ip", "example.test", templatePath, nil, testTiming)
			if !errors.Is(err, tt.want) {
				t.Errorf("openH2Stream: %v, want %v", err, tt.want)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("openH2Stream took %s", d)
			}
		})
	}
}

func TestH2StreamOutlivesHandshakeContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	s, peer := openTestStream(t, ctx, testTiming)
	cancel()
	data := make(chan []byte, 1)
	go peer.serve(false, data)
	time.Sleep(50 * time.Millisecond)
	if _, err := s.Write([]byte("after")); err != nil {
		t.Fatalf("Write after the handshake context ended: %v", err)
	}
	select {
	case got := <-data:
		if string(got) != "after" {
			t.Errorf("peer got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("peer got no DATA")
	}
}
