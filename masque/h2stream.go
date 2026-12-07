// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2Stream is one HTTP/2 Extended CONNECT stream (RFC 8441) on its own
// connection, spoken directly with x/net/http2's Framer.
//
// The driver can't use an HTTP/2 client from the standard library for
// this. From Go 1.27, x/net/http2's Transport wraps net/http, and net/http
// rejects the :protocol pseudo-header that Extended CONNECT needs, with no
// other way to send it. One stream needs little of HTTP/2: the preface and
// settings, one HEADERS frame each way, then DATA frames under flow
// control, plus PINGs to notice a dead path.
type h2Stream struct {
	conn   net.Conn
	fr     *http2.Framer
	timing h2Timing

	wmu          sync.Mutex // serializes frame writes and the flush after them
	bw           *bufio.Writer
	writeTimeout time.Duration // bounds each frame write once the stream is open

	body *io.PipeReader // the response's DATA payload
	pw   *io.PipeWriter

	lastRead   atomic.Int64 // when the last frame arrived, in Unix nanoseconds
	delivering atomic.Bool  // the read loop is blocked handing DATA to Read

	closeOnce sync.Once
	closeErr  error

	mu             sync.Mutex
	windowChanged  chan struct{} // closed and replaced when send credit changes
	connWin        int64         // what the peer lets us send on the connection
	streamWin      int64         // and on the stream
	peerInitWindow int64         // the peer's SETTINGS_INITIAL_WINDOW_SIZE
	maxFrame       uint32        // the largest DATA frame payload the peer accepts
	err            error         // why the stream ended, once it has
	done           chan struct{} // closed once err is set
}

// h2Timing bounds an open stream's frame writes and sets its liveness
// check.
type h2Timing struct {
	ping  time.Duration // how often a PING goes out while the stream is open
	idle  time.Duration // how long the peer may send nothing before the stream fails
	write time.Duration // how long one frame write may block
}

// defaultH2Timing matches HTTP/3's liveness: quic-go sends a keep-alive
// every 10 s and gives up after 30 s of silence.
var defaultH2Timing = h2Timing{ping: h2PingInterval, idle: h2IdleTimeout, write: h2WriteTimeout}

const (
	h2StreamID = 1
	// h2RecvWindow is the receive window opened for the stream and the
	// connection, well above the 1500-byte packets the provider sends.
	h2RecvWindow = 1 << 20
	// h2HandshakeTimeout bounds the wait for the provider's settings and
	// response headers when the context sets no deadline.
	h2HandshakeTimeout = 15 * time.Second
	// h2PingInterval is how often an open stream sends a PING.
	h2PingInterval = 10 * time.Second
	// h2IdleTimeout is how long an open stream waits for any frame from
	// the provider, a PING ACK included, before it fails.
	h2IdleTimeout = 30 * time.Second
	// h2WriteTimeout bounds one frame write on an open stream, so a peer
	// that stops reading can't block a writer for TCP's retransmission
	// timeout.
	h2WriteTimeout = 30 * time.Second
	// h2ResetTimeout bounds Close's best-effort RST_STREAM.
	h2ResetTimeout = 250 * time.Millisecond
	// h2MinFrame and h2MaxFrame bound SETTINGS_MAX_FRAME_SIZE (RFC 9113,
	// section 6.5.2).
	h2MinFrame = 1 << 14
	h2MaxFrame = 1<<24 - 1
)

var (
	// errNoExtendedConnect means the peer didn't enable Extended CONNECT.
	errNoExtendedConnect = errors.New("provider doesn't enable HTTP/2 Extended CONNECT")
	// errH2Idle means the provider sent nothing, not even a PING ACK, for
	// the idle timeout.
	errH2Idle               = errors.New("HTTP/2 connection idle")
	errH2FlowControlTimeout = errors.New("HTTP/2 timed out waiting for send credit")
)

// openH2Stream sends the connection preface and an Extended CONNECT request
// with the given pseudo-headers and headers on conn, and waits for the
// response headers. It returns the stream and the response status; on a
// status outside 2xx the stream is already closed. When ctx ends first, the
// error wraps ctx.Err(). The open stream uses timing for its write bounds
// and liveness check.
func openH2Stream(ctx context.Context, conn net.Conn, protocol, authority, path string, header map[string]string, timing h2Timing) (*h2Stream, int, http.Header, error) {
	// The context ends the handshake through stop; the deadline is a
	// backstop that also applies when the context has none.
	deadline := time.Now().Add(h2HandshakeTimeout)
	if d, ok := ctx.Deadline(); ok {
		deadline = d.Add(time.Second)
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })

	bw := bufio.NewWriter(conn)
	s := &h2Stream{
		conn:           conn,
		fr:             http2.NewFramer(bw, conn),
		bw:             bw,
		timing:         timing,
		connWin:        65535,
		streamWin:      65535,
		peerInitWindow: 65535,
		maxFrame:       h2MinFrame,
		windowChanged:  make(chan struct{}),
		done:           make(chan struct{}),
	}
	s.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	s.fr.SetMaxReadFrameSize(h2MinFrame)

	err := s.handshake(protocol, authority, path, header)
	status := 0
	var rspHeader http.Header
	if err == nil {
		status, rspHeader, err = s.awaitResponse()
	}
	// Stop the context's hook before touching the deadline: once it has
	// run, the context ended, whatever the handshake returned.
	if !stop() {
		err = fmt.Errorf("HTTP/2 handshake: %w", ctx.Err())
	}
	if err != nil {
		_ = conn.Close()
		return nil, 0, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if status < 200 || status > 299 {
		_ = conn.Close()
		return nil, status, rspHeader, nil
	}
	s.body, s.pw = io.Pipe()
	s.writeTimeout = timing.write
	s.lastRead.Store(time.Now().UnixNano())
	go s.readLoop()
	go s.keepAlive()
	return s, status, rspHeader, nil
}

// handshake sends the preface, our settings and the request headers, and
// reads frames until the peer's settings arrive.
func (s *h2Stream) handshake(protocol, authority, path string, header map[string]string) error {
	if _, err := s.bw.WriteString(http2.ClientPreface); err != nil {
		return err
	}
	if err := s.fr.WriteSettings(
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2RecvWindow},
	); err != nil {
		return err
	}
	if err := s.fr.WriteWindowUpdate(0, h2RecvWindow-65535); err != nil {
		return err
	}
	if err := s.bw.Flush(); err != nil {
		return fmt.Errorf("HTTP/2 preface: %w", err)
	}

	// The peer's first frame is its SETTINGS.
	extended := false
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			return fmt.Errorf("HTTP/2 settings: %w", err)
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			if v, ok := sf.Value(http2.SettingEnableConnectProtocol); ok && v == 1 {
				extended = true
			}
			if err := s.applySettings(sf); err != nil {
				return err
			}
			break
		}
		if err := s.handleControl(f); err != nil {
			return err
		}
	}
	if !extended {
		return errNoExtendedConnect
	}

	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":protocol", Value: protocol},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: path},
	}
	for k, v := range header {
		fields = append(fields, hpack.HeaderField{Name: k, Value: v, Sensitive: k == "authorization"})
	}
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			return err
		}
	}
	return s.write(func() error {
		return s.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: h2StreamID, BlockFragment: block.Bytes(), EndHeaders: true,
		})
	})
}

// awaitResponse reads frames until the response headers arrive and returns
// their status.
func (s *h2Stream) awaitResponse() (int, http.Header, error) {
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			return 0, nil, fmt.Errorf("HTTP/2 response: %w", err)
		}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			if f.StreamID != h2StreamID {
				continue
			}
			status, err := strconv.Atoi(f.PseudoValue("status"))
			if err != nil {
				return 0, nil, fmt.Errorf("HTTP/2 response: bad :status %q", f.PseudoValue("status"))
			}
			if status >= 100 && status < 200 {
				continue // an informational response; the final one follows
			}
			header := http.Header{}
			for _, hf := range f.RegularFields() {
				header.Add(hf.Name, hf.Value)
			}
			return status, header, nil
		case *http2.RSTStreamFrame:
			if f.StreamID == h2StreamID {
				return 0, nil, fmt.Errorf("HTTP/2 response: stream reset: %v", f.ErrCode)
			}
		default:
			if err := s.handleControl(f); err != nil {
				return 0, nil, err
			}
		}
	}
}

// readLoop delivers the response's DATA to the body pipe until the stream
// or the connection ends.
func (s *h2Stream) readLoop() {
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			s.fail(err)
			return
		}
		s.lastRead.Store(time.Now().UnixNano())
		switch f := f.(type) {
		case *http2.DataFrame:
			if f.StreamID != h2StreamID {
				continue
			}
			if data := f.Data(); len(data) > 0 {
				if err := s.deliver(data); err != nil {
					s.fail(err)
					return
				}
			}
			// Give the window back once the data is consumed.
			if n := f.Length; n > 0 {
				if err := s.write(func() error {
					if err := s.fr.WriteWindowUpdate(0, n); err != nil {
						return err
					}
					return s.fr.WriteWindowUpdate(h2StreamID, n)
				}); err != nil {
					s.fail(err)
					return
				}
			}
			if f.StreamEnded() {
				s.fail(io.EOF)
				return
			}
		case *http2.MetaHeadersFrame:
			if f.StreamID == h2StreamID && f.StreamEnded() {
				s.fail(io.EOF) // trailers end the stream
				return
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == h2StreamID {
				s.fail(fmt.Errorf("HTTP/2 stream reset: %v", f.ErrCode))
				return
			}
		default:
			if err := s.handleControl(f); err != nil {
				s.fail(err)
				return
			}
		}
	}
}

// deliver hands data to Read. While it waits for a reader, the peer's
// silence doesn't count: frames aren't being read.
func (s *h2Stream) deliver(data []byte) error {
	s.delivering.Store(true)
	_, err := s.pw.Write(data)
	s.lastRead.Store(time.Now().UnixNano())
	s.delivering.Store(false)
	return err
}

// keepAlive sends a PING every timing.ping until the stream ends, and fails
// the stream and closes the connection once the peer has sent nothing for
// timing.idle.
func (s *h2Stream) keepAlive() {
	tick := time.NewTicker(s.timing.ping)
	defer tick.Stop()
	var data [8]byte
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
		}
		if s.silence() >= s.timing.idle {
			s.fail(fmt.Errorf("%w: nothing from the provider in %s", errH2Idle, s.timing.idle))
			_ = s.conn.Close()
			return
		}
		binary.BigEndian.PutUint64(data[:], uint64(time.Now().UnixNano()))
		if err := s.write(func() error { return s.fr.WritePing(false, data) }); err != nil {
			s.fail(fmt.Errorf("HTTP/2 PING: %w", err))
			_ = s.conn.Close()
			return
		}
	}
}

// silence is how long the peer has sent nothing, or zero while the read
// loop waits for a reader.
func (s *h2Stream) silence() time.Duration {
	if s.delivering.Load() {
		return 0
	}
	return time.Since(time.Unix(0, s.lastRead.Load()))
}

// handleControl handles connection-level frames: settings, pings, window
// updates and GOAWAY.
func (s *h2Stream) handleControl(f http2.Frame) error {
	switch f := f.(type) {
	case *http2.SettingsFrame:
		if f.IsAck() {
			return nil
		}
		return s.applySettings(f)
	case *http2.PingFrame:
		if f.IsAck() {
			return nil
		}
		return s.write(func() error { return s.fr.WritePing(true, f.Data) })
	case *http2.WindowUpdateFrame:
		s.mu.Lock()
		switch f.StreamID {
		case 0:
			s.connWin += int64(f.Increment)
		case h2StreamID:
			s.streamWin += int64(f.Increment)
		}
		s.notifyWindowChange()
		s.mu.Unlock()
	case *http2.GoAwayFrame:
		if f.LastStreamID < h2StreamID {
			return fmt.Errorf("HTTP/2 GOAWAY before the stream: %v", f.ErrCode)
		}
		// The stream may finish; it ends when the peer closes it.
	}
	return nil
}

// applySettings applies the peer's settings and acknowledges them. A value
// outside RFC 9113's bounds is a connection error.
func (s *h2Stream) applySettings(f *http2.SettingsFrame) error {
	s.mu.Lock()
	err := f.ForeachSetting(func(st http2.Setting) error {
		if err := st.Valid(); err != nil {
			return fmt.Errorf("HTTP/2 setting %v: %w", st, err)
		}
		switch st.ID {
		case http2.SettingInitialWindowSize:
			// The change applies to the open stream's window too.
			s.streamWin += int64(st.Val) - s.peerInitWindow
			s.peerInitWindow = int64(st.Val)
		case http2.SettingMaxFrameSize:
			s.maxFrame = min(max(st.Val, h2MinFrame), h2MaxFrame)
		}
		return nil
	})
	s.notifyWindowChange()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.write(func() error { return s.fr.WriteSettingsAck() })
}

// notifyWindowChange wakes writers waiting for credit. The caller holds mu.
func (s *h2Stream) notifyWindowChange() {
	close(s.windowChanged)
	s.windowChanged = make(chan struct{})
}

// write runs fn, which writes frames, under the write lock and flushes.
// Once the stream is open, the writes must finish within the write timeout.
func (s *h2Stream) write(fn func() error) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.writeTimeout > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	}
	if err := fn(); err != nil {
		return err
	}
	return s.bw.Flush()
}

// Write sends b as DATA on the stream, waiting for flow-control window as
// needed.
func (s *h2Stream) Write(b []byte) (int, error) {
	sent := 0
	for len(b) > 0 {
		s.mu.Lock()
		if err := s.waitForCredit(); err != nil {
			s.mu.Unlock()
			return sent, err
		}
		n := min(int64(len(b)), s.connWin, s.streamWin, int64(s.maxFrame))
		s.connWin -= n
		s.streamWin -= n
		s.mu.Unlock()

		if err := s.write(func() error { return s.fr.WriteData(h2StreamID, false, b[:n]) }); err != nil {
			s.fail(err)
			return sent, err
		}
		sent += int(n)
		b = b[n:]
	}
	return sent, nil
}

// waitForCredit holds mu on entry and return. Each wait has its own
// deadline, which only resets once the writer makes DATA progress.
func (s *h2Stream) waitForCredit() error {
	if s.err != nil || (s.connWin > 0 && s.streamWin > 0) {
		return s.err
	}
	timer := time.NewTimer(s.writeTimeout)
	defer timer.Stop()
	for s.err == nil && (s.connWin <= 0 || s.streamWin <= 0) {
		windowChanged := s.windowChanged
		s.mu.Unlock()
		select {
		case <-windowChanged:
		case <-s.done:
		case <-timer.C:
			s.fail(errH2FlowControlTimeout)
			_ = s.conn.Close()
		}
		s.mu.Lock()
	}
	return s.err
}

// Read reads the response's DATA.
func (s *h2Stream) Read(b []byte) (int, error) { return s.body.Read(b) }

// fail ends the stream with err, waking writers waiting for window and
// stopping the PINGs.
func (s *h2Stream) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
		close(s.done)
	}
	s.mu.Unlock()
	if s.pw != nil {
		_ = s.pw.CloseWithError(err)
	}
}

// Close resets the stream and closes the connection. It returns promptly
// even when the peer has stopped reading: the RST_STREAM is best effort,
// sent only when no other write holds the connection and only for as long
// as h2ResetTimeout, and closing the connection ends a stuck write.
func (s *h2Stream) Close() error {
	s.closeOnce.Do(func() {
		s.fail(net.ErrClosed)
		if s.wmu.TryLock() {
			_ = s.conn.SetWriteDeadline(time.Now().Add(h2ResetTimeout))
			if s.fr.WriteRSTStream(h2StreamID, http2.ErrCodeCancel) == nil {
				_ = s.bw.Flush()
			}
			s.wmu.Unlock()
		}
		if err := s.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.closeErr = err
		}
	})
	return s.closeErr
}
