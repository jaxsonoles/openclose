package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jaxsonoles/openclose/internal/audit"
	"github.com/jaxsonoles/openclose/internal/paths"
)

// Proxy is the MITM secret firewall. Create with New, bind with Start.
type Proxy struct {
	opts    Options
	logger  *log.Logger
	cred    Credential
	rules   *ruleset
	ca      tls.Certificate
	leaves  *leafCache
	maxBody int64

	transport *http.Transport
	tlsClient *tls.Config // upstream TLS config (websocket tunnels)
	server    *http.Server
	mitm      *http.Server

	mu       sync.Mutex
	ln       net.Listener
	addr     string
	closed   bool
	stats    map[audit.Outcome]int64
	hijacked map[net.Conn]struct{}
}

// New prepares a proxy: loads or generates the CA, rewrites the CA bundle,
// and builds the rule engine from opts.Secrets (read once). Nothing is
// bound until Start.
func New(opts Options) (*Proxy, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	if opts.Logger == nil {
		opts.Logger = log.New(os.Stderr, "openclose proxy: ", log.LstdFlags)
	}
	if opts.CAKeyFile == "" {
		opts.CAKeyFile = paths.CAKeyFile()
	}
	if opts.CACertFile == "" {
		opts.CACertFile = paths.CACertFile()
	}
	if opts.CABundleFile == "" {
		opts.CABundleFile = paths.CABundleFile()
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = defaultMaxBody
	}
	ca, err := EnsureCA(opts.CAKeyFile, opts.CACertFile, opts.CABundleFile)
	if err != nil {
		return nil, err
	}
	cred, err := NewCredential()
	if err != nil {
		return nil, err
	}
	var secrets []Secret
	if opts.Secrets != nil {
		secrets = opts.Secrets.Secrets()
	}
	p := &Proxy{
		opts:     opts,
		logger:   opts.Logger,
		cred:     cred,
		rules:    newRuleset(secrets, opts.Patterns, opts.CLIHosts),
		ca:       ca,
		leaves:   newLeafCache(&ca),
		maxBody:  opts.MaxBodyBytes,
		stats:    map[audit.Outcome]int64{},
		hijacked: map[net.Conn]struct{}{},
	}
	p.tlsClient = &tls.Config{
		RootCAs:    opts.UpstreamRootCAs,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	}
	p.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           p.dialUpstream,
		TLSClientConfig:       p.tlsClient,
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.serveProxy),
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          p.logger,
	}
	p.mitm = &http.Server{
		Handler:           http.HandlerFunc(p.serveMITM),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          p.logger,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if mc, ok := c.(*mitmConn); ok {
				return context.WithValue(withDestination(ctx, mc.dst), schemeKey, mc.scheme)
			}
			return ctx
		},
	}
	return p, nil
}

const schemeKey ctxKey = 100

// Credential is the login clients of this proxy must present.
func (p *Proxy) Credential() Credential { return p.cred }

// CA returns the openclose CA certificate (for tests and doctor).
func (p *Proxy) CA() tls.Certificate { return p.ca }

// Start binds ListenAddr and serves in the background. It fails fast if
// the port cannot be bound.
func (p *Proxy) Start() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return "", errors.New("proxy: closed")
	}
	if p.ln != nil {
		return p.addr, nil
	}
	ln, err := net.Listen("tcp", p.opts.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("proxy: bind %s: %w", p.opts.ListenAddr, err)
	}
	p.ln = ln
	p.addr = ln.Addr().String()
	go func() {
		if err := p.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.logger.Printf("serve: %v", err)
		}
	}()
	return p.addr, nil
}

// Addr is the bound address ("127.0.0.1:port"), or "" before Start.
func (p *Proxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addr
}

// Close stops listening and closes every connection, including tunnels.
func (p *Proxy) Close(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	conns := make([]net.Conn, 0, len(p.hijacked))
	for c := range p.hijacked {
		conns = append(conns, c)
	}
	p.mu.Unlock()

	var errs []error
	if err := p.server.Shutdown(ctx); err != nil {
		errs = append(errs, p.server.Close())
	}
	if err := p.mitm.Shutdown(ctx); err != nil {
		errs = append(errs, p.mitm.Close())
	}
	for _, c := range conns {
		_ = c.Close()
	}
	p.transport.CloseIdleConnections()
	return errors.Join(errs...)
}

// Stats returns the number of audit rows per outcome since New.
func (p *Proxy) Stats() map[audit.Outcome]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[audit.Outcome]int64, len(p.stats))
	for k, v := range p.stats {
		out[k] = v
	}
	return out
}

func (p *Proxy) track(c net.Conn) {
	p.mu.Lock()
	p.hijacked[c] = struct{}{}
	p.mu.Unlock()
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.hijacked, c)
	p.mu.Unlock()
}

// record fills the session, counts the outcome and appends the row. An
// append error is logged and otherwise ignored: the request has already
// been handled.
func (p *Proxy) record(row *audit.Row) {
	row.Session = p.opts.Session
	if row.Time.IsZero() {
		row.Time = time.Now()
	}
	p.mu.Lock()
	p.stats[row.Outcome]++
	p.mu.Unlock()
	if p.opts.Recorder == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.opts.Recorder.Append(ctx, row); err != nil {
		p.logger.Printf("audit append failed (request was still handled): %v", err)
	}
}

// serveProxy handles the client-facing side: CONNECT tunnels and plain
// absolute-URI proxy requests. Requests without the credential are answered
// with 407 and not audited: git sends one before every login, and any local
// user could otherwise fill the log.
func (p *Proxy) serveProxy(w http.ResponseWriter, r *http.Request) {
	if !p.cred.Authorize(w, r) {
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "openclose: not a proxy request", http.StatusBadRequest)
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	defPort := "80"
	if scheme == "https" {
		defPort = "443"
	}
	dst, err := p.resolveDestination(r.Context(), r.URL.Host, defPort)
	if err != nil {
		p.refuseDestination(w, r, r.URL.Host, err)
		return
	}
	p.handleRequest(w, r, dst, scheme)
}

// refuseDestination answers a request whose destination could not be
// resolved or is private.
func (p *Proxy) refuseDestination(w http.ResponseWriter, r *http.Request, host string, err error) {
	row := &audit.Row{Host: host, Method: r.Method, Path: p.rules.redact(r.URL.Path)}
	drain(r.Body)
	var pe *errPrivateAddress
	if errors.As(err, &pe) {
		row.Outcome, row.Reason, row.Status = audit.Refused, ReasonPrivateAddress, http.StatusForbidden
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "openclose: refused: %s is a private address\n", host)
		p.logger.Printf("refused %s %s: %s", r.Method, host, ReasonPrivateAddress)
	} else {
		row.Outcome, row.Status = audit.Allowed, http.StatusBadGateway
		row.Reason = ReasonUpstreamError + ": " + p.rules.redact(err.Error())
		http.Error(w, "openclose: "+p.rules.redact(err.Error()), http.StatusBadGateway)
	}
	p.record(row)
}

// handleConnect checks the tunnel target, hijacks the connection and
// starts the MITM.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	dst, err := p.resolveDestination(r.Context(), r.Host, "443")
	if err != nil {
		p.refuseDestination(w, r, r.Host, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "openclose: hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "openclose: hijack: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	go p.serveTunnel(&bufferedConn{Conn: conn, r: brw.Reader}, dst)
}

// serveTunnel runs one CONNECT tunnel: TLS (MITM with a per-host leaf) or
// plain HTTP, then hands the connection to the MITM http.Server.
func (p *Proxy) serveTunnel(conn *bufferedConn, dst *destination) {
	p.track(conn)
	defer p.untrack(conn)

	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	peek, err := conn.r.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return
	}
	var served net.Conn = conn
	scheme := "http"
	if peek[0] == 0x16 { // TLS handshake record
		scheme = "https"
		mc := &mitmConn{dst: dst, scheme: scheme}
		cfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				name := normalizeHost(hello.ServerName)
				if name == "" {
					name = dst.host
				}
				mc.sni = name
				// Look the peer up now: if it rejects our leaf it closes
				// its socket before we see the handshake error.
				mc.client = peerProcessName(conn.RemoteAddr(), conn.LocalAddr())
				return p.leaves.get(name)
			},
		}
		tc := tls.Server(conn, cfg)
		hctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			host := mc.sni
			if host == "" {
				host = dst.host
			}
			p.logger.Printf("tls handshake failed for %s (client %q): %v", host, mc.client, err)
			p.record(&audit.Row{Host: host, Method: http.MethodConnect, Outcome: audit.TLSFailed,
				Reason: err.Error(), Client: mc.client})
			_ = conn.Close()
			return
		}
		mc.Conn = tc
		served = mc
	} else {
		served = &mitmConn{Conn: conn, dst: dst, scheme: scheme}
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		_ = served.Close()
		return
	}
	// Serve returns as soon as the one-shot listener is exhausted; the
	// connection itself is served on the server's own goroutine.
	if err := p.mitm.Serve(&oneConnListener{c: served}); err != nil && !errors.Is(err, errListenerDone) {
		_ = served.Close()
	}
}

// serveMITM handles requests read from inside a tunnel.
func (p *Proxy) serveMITM(w http.ResponseWriter, r *http.Request) {
	dst, _ := r.Context().Value(destKey).(*destination)
	scheme, _ := r.Context().Value(schemeKey).(string)
	if dst == nil {
		http.Error(w, "openclose: no tunnel destination", http.StatusInternalServerError)
		return
	}
	p.handleRequest(w, r, dst, scheme)
}

func isWebSocket(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// outBody is what goes upstream after screening.
type outBody struct {
	reader        io.ReadCloser
	length        int64 // -1 unknown (chunked)
	stripEncoding bool  // we send plaintext of a gzip body
	scan          *scanningReader
}

// screenHost is the host the secret rules are applied to: dst, unless the
// Host header names another host. A shared front end (a CDN, or every
// project under supabase.co) routes on that header, so such a request may
// not end up at dst; it gets a name no binding matches, and any secret or
// placeholder in it is refused. The same goes for a host reached over plain
// http, where anyone on the network path could read the secret, unless it is
// loopback or in Options.PlainHTTPHosts.
func (p *Proxy) screenHost(r *http.Request, dst *destination, scheme string) string {
	name := r.Host
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	name = normalizeHost(name)
	if name != "" && name != dst.host {
		return dst.host + " (Host: " + p.rules.redact(name) + ")"
	}
	if scheme != "https" && !isLoopbackHost(dst.host) && !hostMatches(p.opts.PlainHTTPHosts, dst.host) {
		return dst.host + plainHTTPSuffix
	}
	return dst.host
}

// handleRequest screens one request toward dst, forwards it, streams the
// response back and appends exactly one audit row.
func (p *Proxy) handleRequest(w http.ResponseWriter, r *http.Request, dst *destination, scheme string) {
	host := p.screenHost(r, dst, scheme)
	row := &audit.Row{Host: dst.display(scheme), Method: r.Method, Path: p.rules.redact(r.URL.Path)}

	if isWebSocket(r) {
		p.handleWebSocket(w, r, dst, scheme, row)
		return
	}

	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && enc != "gzip" {
		p.refuse(w, r, row, verdict{Reason: ReasonUnsupportedEncoding,
			Body: fmt.Sprintf("openclose: refused: unsupported request Content-Encoding %q\n", enc)})
		return
	}
	isGzip := enc == "gzip"

	// Read the body up to the cap; anything larger is streamed.
	var (
		raw       []byte
		prefix    []byte
		streaming bool
		hasBody   = r.Body != nil && r.ContentLength != 0
	)
	if hasBody {
		if r.ContentLength > p.maxBody {
			streaming = true
		} else {
			buf, err := io.ReadAll(io.LimitReader(r.Body, p.maxBody+1))
			if err != nil {
				http.Error(w, "openclose: reading request body: "+p.rules.redact(err.Error()), http.StatusBadRequest)
				return
			}
			if int64(len(buf)) > p.maxBody {
				streaming, prefix = true, buf
			} else {
				raw = buf
			}
		}
	}

	var (
		v  verdict
		ob outBody
	)
	switch {
	case !hasBody:
		v, _ = p.rules.screenRequest(r, host, nil)
	case streaming:
		v, _ = p.rules.screenRequest(r, host, nil)
		if v.refused() {
			break
		}
		sr := newScanningReader(r.Body, newWindowScanner(p.rules, host, &v), isGzip)
		defer sr.Close()
		if act := sr.first(prefix); act != nil {
			v = refusalVerdict(v, act)
			break
		}
		v.note(ReasonBodyTooLargeForSubst)
		ob = outBody{reader: sr, length: r.ContentLength, scan: sr}
		if prefix != nil {
			ob.length = -1 // length was unknown (chunked); keep it so
		}
	case isGzip:
		plain, fits, err := gunzipLimited(raw, p.maxBody)
		if err != nil {
			v = verdict{Reason: ReasonUnsupportedEncoding, Body: "openclose: refused: request body is not valid gzip\n"}
			v.Status = http.StatusForbidden
			break
		}
		if !fits {
			// Plaintext above the cap: scan it through the window and
			// forward the compressed bytes untouched.
			v, _ = p.rules.screenRequest(r, host, nil)
			if v.refused() {
				break
			}
			gz, _ := gzip.NewReader(bytes.NewReader(raw))
			act, err := scanReaderSync(gz, newWindowScanner(p.rules, host, &v))
			if err != nil {
				v = verdict{Reason: ReasonUnsupportedEncoding, Body: "openclose: refused: request body is not valid gzip\n"}
				v.Status = http.StatusForbidden
				break
			}
			if act != nil {
				v = refusalVerdict(v, act)
				break
			}
			v.note(ReasonBodyTooLargeForSubst)
			ob = outBody{reader: io.NopCloser(bytes.NewReader(raw)), length: int64(len(raw))}
			break
		}
		var nb []byte
		v, nb = p.rules.screenRequest(r, host, plain)
		if v.refused() {
			break
		}
		if bytes.Equal(nb, plain) {
			ob = outBody{reader: io.NopCloser(bytes.NewReader(raw)), length: int64(len(raw))}
		} else {
			// Rewritten: send the plaintext and drop the encoding header.
			ob = outBody{reader: io.NopCloser(bytes.NewReader(nb)), length: int64(len(nb)), stripEncoding: true}
		}
	default:
		var nb []byte
		v, nb = p.rules.screenRequest(r, host, raw)
		if !v.refused() {
			ob = outBody{reader: io.NopCloser(bytes.NewReader(nb)), length: int64(len(nb))}
		}
	}
	if v.refused() {
		p.refuse(w, r, row, v)
		return
	}
	row.Path = p.rules.redact(r.URL.Path)
	row.Outcome, row.Reason = v.Outcome, v.Reason
	row.Placeholders, row.Substituted = v.Placeholders, v.Substituted
	p.forward(w, r, dst, scheme, row, ob)
}

func refusalVerdict(v verdict, act *action) verdict {
	return verdict{Outcome: audit.Refused, Reason: act.reason, Status: http.StatusForbidden,
		Body: act.body, Placeholders: v.Placeholders}
}

// forward sends the screened request upstream and streams the response.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, dst *destination, scheme string, row *audit.Row, ob outBody) {
	ctx := withDestination(r.Context(), dst)
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.Host = dst.hostPort()
	if out.Host == "" {
		out.Host = dst.host
	}
	stripHopByHop(out.Header)
	out.Header.Del("Content-Length")
	if ob.stripEncoding {
		out.Header.Del("Content-Encoding")
	}
	var counter *countingReader
	if ob.reader != nil {
		counter = &countingReader{r: ob.reader}
		out.Body = counter
		out.ContentLength = ob.length
	} else {
		out.Body = http.NoBody
		out.ContentLength = 0
	}

	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		if ob.scan != nil && ob.scan.refusal != nil {
			p.refuse(w, r, row, refusalVerdict(verdict{Placeholders: row.Placeholders}, ob.scan.refusal))
			return
		}
		msg := p.rules.redact(err.Error())
		row.Status = http.StatusBadGateway
		row.Reason = ReasonUpstreamError + ": " + msg
		if counter != nil {
			row.ReqBytes = counter.n
		}
		p.logger.Printf("upstream %s %s: %s", r.Method, row.Host, msg)
		http.Error(w, "openclose: upstream error: "+msg, http.StatusBadGateway)
		p.record(row)
		return
	}
	defer resp.Body.Close()

	h := w.Header()
	for k, vs := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		h[k] = append([]string(nil), vs...)
	}
	w.WriteHeader(resp.StatusCode)
	row.Status = resp.StatusCode
	row.RespBytes = streamResponse(w, resp.Body)
	if counter != nil {
		row.ReqBytes = counter.n
	}
	p.record(row)
}

// streamResponse copies body to w, flushing after every read so SSE
// events reach the client as they arrive. Returns bytes written.
func streamResponse(w http.ResponseWriter, body io.Reader) int64 {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	var n int64
	for {
		nr, err := body.Read(buf)
		if nr > 0 {
			nw, werr := w.Write(buf[:nr])
			n += int64(nw)
			if werr != nil {
				return n
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return n
		}
	}
}

// refuse writes the 403 and records the refused row. The request body is
// drained first so the client can finish sending before it reads the
// response (a reset would otherwise race the 403).
func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, row *audit.Row, v verdict) {
	drain(r.Body)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(v.Body)))
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, v.Body)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	row.Outcome, row.Reason, row.Status = audit.Refused, v.Reason, http.StatusForbidden
	row.Placeholders = v.Placeholders
	p.logger.Printf("refused %s %s %s: %s", row.Method, row.Host, audit.Printable(row.Path), v.Reason)
	p.record(row)
}

// handleWebSocket screens the handshake like any request, relays it, and
// then tunnels frames untouched in both directions.
func (p *Proxy) handleWebSocket(w http.ResponseWriter, r *http.Request, dst *destination, scheme string, row *audit.Row) {
	v, _ := p.rules.screenRequest(r, p.screenHost(r, dst, scheme), nil)
	if v.refused() {
		p.refuse(w, r, row, v)
		return
	}
	row.Path = p.rules.redact(r.URL.Path)
	row.Outcome, row.Reason = v.Outcome, v.Reason
	row.Placeholders, row.Substituted = v.Placeholders, v.Substituted

	ctx := withDestination(r.Context(), dst)
	up, err := p.dialTunnel(ctx, dst, scheme)
	if err != nil {
		msg := p.rules.redact(err.Error())
		row.Status, row.Reason = http.StatusBadGateway, ReasonUpstreamError+": "+msg
		http.Error(w, "openclose: upstream error: "+msg, http.StatusBadGateway)
		p.record(row)
		return
	}
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.Host = dst.hostPort()
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	if err := out.Write(up); err != nil {
		_ = up.Close()
		http.Error(w, "openclose: upstream error: "+p.rules.redact(err.Error()), http.StatusBadGateway)
		row.Status, row.Reason = http.StatusBadGateway, ReasonUpstreamError
		p.record(row)
		return
	}
	upReader := bufio.NewReader(up)
	resp, err := http.ReadResponse(upReader, out)
	if err != nil {
		_ = up.Close()
		http.Error(w, "openclose: upstream error: "+p.rules.redact(err.Error()), http.StatusBadGateway)
		row.Status, row.Reason = http.StatusBadGateway, ReasonUpstreamError
		p.record(row)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "openclose: hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	p.track(client)
	p.track(up)
	defer p.untrack(client)
	defer p.untrack(up)
	defer client.Close()
	defer up.Close()

	fmt.Fprintf(client, "HTTP/1.1 %s\r\n", resp.Status)
	_ = resp.Header.Write(client)
	_, _ = io.WriteString(client, "\r\n")
	row.Status = resp.StatusCode
	p.record(row)

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(client, resp.Body)
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, brw.Reader); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upReader); done <- struct{}{} }()
	<-done
}

// dialTunnel opens a raw upstream connection (TLS for https) for
// WebSocket relays.
func (p *Proxy) dialTunnel(ctx context.Context, dst *destination, scheme string) (net.Conn, error) {
	raw, err := p.dialUpstream(ctx, "tcp", dst.hostPort())
	if err != nil {
		return nil, err
	}
	if scheme != "https" {
		return raw, nil
	}
	cfg := p.tlsClient.Clone()
	cfg.ServerName = dst.host
	tc := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

var hopByHop = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Proxy-Connection": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

func isHopByHop(k string) bool { return hopByHop[http.CanonicalHeaderKey(k)] }

func stripHopByHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				h.Del(t)
			}
		}
	}
	for k := range hopByHop {
		h.Del(k)
	}
}

func drain(body io.Reader) {
	if body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, drainLimit))
	}
}

type countingReader struct {
	r io.ReadCloser
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) Close() error { return c.r.Close() }

// Close releases the gzip decoder goroutine, if any.
func (r *scanningReader) Close() error {
	if r.gz != nil {
		r.gz.abort()
	}
	return nil
}

// bufferedConn replays bytes a bufio.Reader already consumed.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// mitmConn is a tunnel connection handed to the MITM server; it carries
// the checked destination and the SNI seen during the handshake.
type mitmConn struct {
	net.Conn
	dst    *destination
	scheme string
	sni    string
	client string // peer process name, looked up during the handshake
}

var errListenerDone = errors.New("proxy: one-shot listener exhausted")

// oneConnListener yields a single connection to http.Server.Serve.
type oneConnListener struct {
	mu   sync.Mutex
	c    net.Conn
	done bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return nil, errListenerDone
	}
	l.done = true
	return l.c, nil
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.c.LocalAddr() }
