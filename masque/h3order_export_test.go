// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
)

// H3ReaderOrder is which of an HTTP/3 session's two readers, the stream's
// capsule reader or its datagram reader, learns first that the session's
// stream ended. Over HTTP/3 both learn it from the same stream read, so
// without a test forcing one order the Go scheduler picks it.
type H3ReaderOrder int

const (
	// StreamReaderFirst holds the datagram reader's error until the session
	// has ended, so the stream's reader ends it first.
	StreamReaderFirst H3ReaderOrder = iota
	// DatagramReaderFirst holds the stream's end, and a SESSION_END capsule
	// that came before it, from the stream's reader until the datagram
	// reader has its error and has had datagramFirstGrace to act on it.
	DatagramReaderFirst
)

// datagramFirstGrace is how long DatagramReaderFirst holds the stream's end
// after the datagram reader has its error. A datagram reader that ended the
// session on its own error does so well within it.
const datagramFirstGrace = 100 * time.Millisecond

// WithH3ReaderOrder returns a copy of cfg whose HTTP/3 sessions hand the end
// of their stream to the two readers in order, for the tests in package
// masque_test. forced reports how many times a session's end was handed out
// in that order, so a test can check that the order was exercised: with
// StreamReaderFirst, each datagram error held until its session ended; with
// DatagramReaderFirst, each stream end held while the datagram reader had
// its error and the session was still open.
func WithH3ReaderOrder(cfg Config, order H3ReaderOrder) (_ Config, forced func() int) {
	var n atomic.Int32
	cfg.h3Readers = &h3ReaderHook{wrap: func(t *tunnel, stream io.Reader, datagrams datagramSource) (io.Reader, datagramSource) {
		o := &orderedReaders{t: t, order: order, forced: &n, src: datagrams, datagramFailed: make(chan struct{})}
		if order == DatagramReaderFirst {
			return &heldStream{o: o, r: stream}, o
		}
		return stream, o
	}}
	return cfg, func() int { return int(n.Load()) }
}

// orderedReaders is one HTTP/3 session's datagram source, ordered against
// its stream as WithH3ReaderOrder describes.
type orderedReaders struct {
	t      *tunnel
	order  H3ReaderOrder
	forced *atomic.Int32
	src    datagramSource

	datagramFailed chan struct{} // closed once src returned an error
	failOnce       sync.Once
}

func (o *orderedReaders) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	data, err := o.src.ReceiveDatagram(ctx)
	if err == nil {
		return data, nil
	}
	switch o.order {
	case StreamReaderFirst:
		// The stream's read failed, or the session's context ended, so the
		// session ends without this reader.
		<-o.t.done
		o.forced.Add(1)
	case DatagramReaderFirst:
		o.failOnce.Do(func() { close(o.datagramFailed) })
	}
	return nil, err
}

// holdStreamEnd waits, before the stream's reader may see the stream's end,
// until the datagram reader has its error and has had datagramFirstGrace to
// act on it. It returns at once if the session already ended.
func (o *orderedReaders) holdStreamEnd() {
	select {
	case <-o.datagramFailed:
	case <-o.t.done:
		return
	}
	select {
	case <-o.t.done:
		return
	default:
	}
	o.forced.Add(1)
	select {
	case <-o.t.done:
	case <-time.After(datagramFirstGrace):
	}
}

// heldStream is a session's stream that gives out whole capsules as they
// arrive, but holds a SESSION_END capsule, and the stream's end, until
// holdStreamEnd returns. The stream ends right after a SESSION_END, so the
// capsule is held with the end it comes with.
type heldStream struct {
	o   *orderedReaders
	r   io.Reader
	in  []byte // read from r, not yet a whole capsule to give out
	out []byte // ready to give out
	err error  // r's error, given out once out is empty
}

func (h *heldStream) Read(p []byte) (int, error) {
	for len(h.out) == 0 && h.err == nil {
		typ, n, ok := splitCapsule(h.in)
		if ok && typ != capsuleSessionEnd {
			h.out, h.in = h.in[:n:n], h.in[n:]
			break
		}
		h.fill()
		for ok && h.err == nil { // a SESSION_END: read on to the stream's end
			h.fill()
		}
		if h.err != nil {
			h.o.holdStreamEnd()
			h.out, h.in = h.in, nil
		}
	}
	if len(h.out) == 0 {
		return 0, h.err
	}
	n := copy(p, h.out)
	h.out = h.out[n:]
	return n, nil
}

// fill reads once from the stream into in.
func (h *heldStream) fill() {
	buf := make([]byte, 64*1024)
	n, err := h.r.Read(buf)
	h.in = append(h.in, buf[:n]...)
	h.err = err
}

// splitCapsule returns the type and length of the whole capsule b starts
// with, and false when b doesn't hold one yet.
func splitCapsule(b []byte) (typ uint64, n int, ok bool) {
	typ, tn, err := quicvarint.Parse(b)
	if err != nil {
		return 0, 0, false
	}
	length, ln, err := quicvarint.Parse(b[tn:])
	if err != nil || length > uint64(len(b)-tn-ln) {
		return 0, 0, false
	}
	return typ, tn + ln + int(length), true
}
