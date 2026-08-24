package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
)

const (
	defaultMaxBody = 8 << 20
	// streamChunk is the read size in streaming mode. It must exceed
	// flate's 32 KiB output window: see scanningReader.
	streamChunk = 256 << 10
	// minWindow is the smallest rolling window (patterns can be long).
	minWindow = 4096
	// drainLimit bounds how much of a refused streaming body we read to
	// let the client finish sending before it reads our 403.
	drainLimit = 64 << 20
)

var errBodyRefused = errors.New("openclose: body refused")

// windowScanner scans a stream chunk by chunk, keeping a tail at least as
// long as the longest secret value in base64 so matches spanning chunk
// boundaries are still seen. Decisions are made in streaming mode:
// nothing can be rewritten, so scrub/substitute become refuse/note.
type windowScanner struct {
	rs     *ruleset
	host   string
	v      *verdict
	tail   []byte
	window int
	// leadSkip is the alignment of a base64 run that continues into the
	// next view from before the tail (-1: none).
	leadSkip int
}

func newWindowScanner(rs *ruleset, host string, v *verdict) *windowScanner {
	w := rs.scanner.MaxValueLen()*4/3 + 4
	if w < minWindow {
		w = minWindow
	}
	return &windowScanner{rs: rs, host: host, v: v, window: w, leadSkip: -1}
}

// scan checks one chunk and returns the refusing action, if any.
func (w *windowScanner) scan(chunk []byte) *action {
	buf := make([]byte, 0, len(w.tail)+len(chunk))
	buf = append(buf, w.tail...)
	buf = append(buf, chunk...)
	for _, f := range w.rs.scanner.scanView(buf, 0, w.leadSkip) {
		if f.End <= len(w.tail) {
			continue // entirely inside the already-decided tail
		}
		act := w.rs.decide(w.v, f, w.host, locBody, true)
		if act.kind == actRefuse {
			return &act
		}
	}
	w.leadSkip = -1
	if len(buf) > w.window {
		cut := len(buf) - w.window
		// If a base64 run spans the cut, remember its alignment so the
		// next view decodes it once, correctly, instead of four times.
		if start := runStartBefore(buf, cut); start >= 0 {
			w.leadSkip = (cut - start) % 4
		}
		w.tail = append([]byte(nil), buf[cut:]...)
	} else {
		w.tail = buf
	}
	return nil
}

// runStartBefore returns the start of the base64 run covering buf[cut]
// that began before cut, or -1.
func runStartBefore(buf []byte, cut int) int {
	if cut <= 0 || cut >= len(buf) || !isBase64Byte(buf[cut]) {
		return -1
	}
	start := cut
	for start > 0 && isBase64Byte(buf[start-1]) {
		start--
	}
	if start == cut {
		return -1
	}
	return start
}

// scanReaderSync pulls r through the window scanner (used for in-memory
// gzip bodies whose plaintext exceeds the cap).
func scanReaderSync(r io.Reader, ws *windowScanner) (*action, error) {
	buf := make([]byte, streamChunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if act := ws.scan(buf[:n]); act != nil {
				return act, nil
			}
		}
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// gunzipLimited decompresses raw, returning ok=false if the plaintext
// exceeds limit bytes.
func gunzipLimited(raw []byte, limit int64) ([]byte, bool, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, false, err
	}
	out, err := io.ReadAll(io.LimitReader(gz, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(out)) > limit {
		return nil, false, nil
	}
	return out, true, nil
}

// scanningReader is the request body in streaming mode: every chunk is
// scanned before it is released to the transport. A refusal makes Read
// fail with errBodyRefused, which aborts the upstream request before the
// offending bytes leave the host.
//
// For gzip bodies the plaintext is produced by a decoder goroutine fed
// chunk by chunk. flate can hold up to 32 KiB of decoded output back
// until its window fills or a block ends, so each raw chunk is held back
// until the next one has been decoded and scanned (chunks are 256 KiB, so
// one chunk of hold-back is always enough).
type scanningReader struct {
	src     io.Reader
	ws      *windowScanner
	gz      *streamGunzip
	pending []byte
	held    []byte
	err     error
	refusal *action
}

func newScanningReader(src io.Reader, ws *windowScanner, isGzip bool) *scanningReader {
	r := &scanningReader{src: src, ws: ws}
	if isGzip {
		r.gz = newStreamGunzip(ws)
	}
	return r
}

// first scans an already-read prefix so refusals in it surface before
// anything is sent upstream.
func (r *scanningReader) first(prefix []byte) *action {
	if len(prefix) == 0 {
		return nil
	}
	if act := r.scanChunk(prefix); act != nil {
		return act
	}
	r.release(prefix)
	return nil
}

func (r *scanningReader) scanChunk(chunk []byte) *action {
	if r.gz != nil {
		return r.gz.push(chunk)
	}
	return r.ws.scan(chunk)
}

// release queues a scanned chunk for the transport, honouring the gzip
// hold-back.
func (r *scanningReader) release(chunk []byte) {
	if r.gz == nil {
		r.pending = append(r.pending, chunk...)
		return
	}
	r.pending = append(r.pending, r.held...)
	r.held = chunk
}

func (r *scanningReader) refuse(act *action) {
	r.refusal = act
	r.err = errBodyRefused
	if r.gz != nil {
		r.gz.abort()
	}
}

func (r *scanningReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		chunk := make([]byte, streamChunk)
		n, err := r.src.Read(chunk)
		if n > 0 {
			if act := r.scanChunk(chunk[:n]); act != nil {
				r.refuse(act)
				return 0, r.err
			}
			r.release(chunk[:n])
		}
		if err != nil {
			r.err = err
			if err == io.EOF && r.gz != nil {
				if act, gerr := r.gz.finish(); act != nil {
					r.refuse(act)
					return 0, r.err
				} else if gerr != nil {
					r.refuse(&action{kind: actRefuse, reason: ReasonUnsupportedEncoding,
						body: "openclose: refused: request body is not valid gzip\n"})
					return 0, r.err
				}
				r.pending = append(r.pending, r.held...)
				r.held = nil
			}
			if len(r.pending) == 0 {
				return 0, r.err
			}
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// streamGunzip decodes a gzip stream fed chunk by chunk and scans the
// plaintext through a windowScanner. push returns only after the decoder
// has consumed the chunk and scanned every byte it could produce.
type streamGunzip struct {
	ws      *windowScanner
	in      chan []byte
	idle    chan struct{}
	done    chan struct{}
	quit    chan struct{}
	started bool
	closed  bool
	refusal *action
	err     error
}

func newStreamGunzip(ws *windowScanner) *streamGunzip {
	g := &streamGunzip{ws: ws, in: make(chan []byte), idle: make(chan struct{}),
		done: make(chan struct{}), quit: make(chan struct{})}
	go g.run()
	return g
}

// feeder is the decoder's input: it announces idleness before blocking
// for the next chunk, which is how push learns the previous chunk has
// been fully consumed.
type feeder struct {
	g   *streamGunzip
	cur []byte
	eof bool
}

func (f *feeder) Read(p []byte) (int, error) {
	for len(f.cur) == 0 {
		if f.eof {
			return 0, io.EOF
		}
		select {
		case f.g.idle <- struct{}{}:
		case <-f.g.quit:
			return 0, io.ErrClosedPipe
		}
		select {
		case chunk, ok := <-f.g.in:
			if !ok {
				f.eof = true
				continue
			}
			f.cur = chunk
		case <-f.g.quit:
			return 0, io.ErrClosedPipe
		}
	}
	n := copy(p, f.cur)
	f.cur = f.cur[n:]
	return n, nil
}

func (g *streamGunzip) run() {
	defer close(g.done)
	gz, err := gzip.NewReader(&feeder{g: g})
	if err != nil {
		g.err = err
		return
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := gz.Read(buf)
		if n > 0 {
			if act := g.ws.scan(buf[:n]); act != nil {
				g.refusal = act
				return
			}
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			g.err = err
			return
		}
	}
}

func (g *streamGunzip) waitIdle() bool {
	select {
	case <-g.idle:
		return true
	case <-g.done:
		return false
	}
}

// push feeds one raw chunk and blocks until it has been decoded and
// scanned. It returns the refusing action if the plaintext was refused
// or the stream is not valid gzip.
func (g *streamGunzip) push(chunk []byte) *action {
	if !g.started {
		g.started = true
		if !g.waitIdle() {
			return g.result()
		}
	}
	select {
	case g.in <- chunk:
	case <-g.done:
		return g.result()
	}
	if !g.waitIdle() {
		return g.result()
	}
	return nil
}

// finish signals end of input and waits for the decoder to drain.
func (g *streamGunzip) finish() (*action, error) {
	if !g.closed {
		g.closed = true
		if !g.started {
			g.started = true
			g.waitIdle()
		}
		close(g.in)
	}
	<-g.done
	return g.refusal, g.err
}

func (g *streamGunzip) abort() {
	select {
	case <-g.quit:
	default:
		close(g.quit)
	}
}

func (g *streamGunzip) result() *action {
	<-g.done
	if g.refusal != nil {
		return g.refusal
	}
	if g.err != nil {
		return &action{kind: actRefuse, reason: ReasonUnsupportedEncoding,
			body: "openclose: refused: request body is not valid gzip\n"}
	}
	return nil
}
