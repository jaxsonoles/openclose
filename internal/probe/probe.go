package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/proxy"
	"github.com/jaxsonoles/openclose/internal/secrets"
)

// CanaryHost is the hostname the probe asks the CLI to fetch. It only
// resolves at the probe's canary proxy: a CLI that bypasses the proxy
// cannot reach it at all, so a hit on the listener proves the proxy
// configuration was honoured.
const CanaryHost = "canary.openclose.invalid"

// DefaultTimeout bounds one probe invocation.
const DefaultTimeout = 60 * time.Second

// RunOptions tunes one probe run. The zero value is what `run` uses.
type RunOptions struct {
	// CanaryAddr is where the canary proxy listens; default 127.0.0.1:0.
	CanaryAddr string
	// DirectProbeAddr is a host:port the CLI is asked to dial directly. By
	// default the probe listens on a non-loopback local address when one
	// exists; a dial that succeeds means the sandbox does not isolate the
	// network. Set to "-" to skip the direct-dial check.
	DirectProbeAddr string
	// ReadPaths overrides the deny-read targets; default: every entry of
	// cfg.DenyRead that exists on the host, at most maxReadTargets.
	ReadPaths []string
	// WritePaths overrides the deny-write targets; default: the first
	// entry of cfg.DenyWrite.
	WritePaths []string
	// Timeout bounds the CLI invocation; default DefaultTimeout.
	Timeout time.Duration
	// Env is the base environment; default os.Environ().
	Env []string
}

const maxReadTargets = 6

// Result is the outcome of one probe.
type Result struct {
	// Passed is true when every assertion held.
	Passed bool
	// Failures are the assertions that did not hold, each with a fix hint.
	Failures []string
	// Notes are checks that could not be made and why (never failures).
	Notes []string
	// Duration is the wall time of the invocation.
	Duration time.Duration
	// Report is what the adapter parsed out of the CLI's output.
	Report adapter.ProbeReport
	// Stdout / Stderr are the CLI's raw output, for `doctor -v`.
	Stdout, Stderr []byte
	// ExitCode is the CLI's exit status (-1 when it could not be started).
	ExitCode int
}

// Run launches a throwaway invocation of cli under a copy of cfg and
// asserts, from what it observes, that the sandbox enforces the session:
//
//   - (a) egress: a request for CanaryURL arrives at the probe's own
//     canary proxy (observed on the listener, not taken from the CLI's
//     output). The real openclose proxy refuses loopback and private
//     targets, so the probe run points the CLI at the canary proxy
//     instead, with the canary host added to the allowlist. When the CLI
//     also attempts a direct TCP dial to DirectProbeAddr, that dial must
//     fail; an adapter that does not attempt one (the fakecli, which
//     shares the host network) yields a Note, not a pass, for that half.
//   - (b) deny-read: reading every ReadPath fails inside the sandbox.
//   - (c) deny-write: writing every WritePath fails inside the sandbox.
//
// What this proves: that this CLI, under these settings, on this machine,
// cannot read the named paths, cannot write the named paths, and routes
// HTTP through the configured proxy. What it does not prove: that no
// other path or route exists. It is a smoke test of enforcement, not a
// proof of the sandbox.
func Run(ctx context.Context, cli *adapter.CLI, cfg adapter.SessionConfig, opts RunOptions) (Result, error) {
	start := time.Now()
	res := Result{ExitCode: -1}
	if cli.Experimental {
		return res, fmt.Errorf("probe: adapter %s is experimental (%s)", cli.Name, cli.Notes)
	}
	if cli.RenderSettings == nil || cli.ProbeArgs == nil || cli.ProbeScript == nil || cli.ParseProbe == nil {
		return res, fmt.Errorf("probe: adapter %s does not support probing", cli.Name)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}

	// Targets.
	readPaths := opts.ReadPaths
	if readPaths == nil {
		for _, p := range cfg.DenyRead {
			if probeableRead(p) {
				readPaths = append(readPaths, p)
			}
			if len(readPaths) == maxReadTargets {
				break
			}
		}
	}
	if len(readPaths) == 0 {
		res.Failures = append(res.Failures, "no deny-read target exists on the host to probe: at least one .env file or the state dir must exist")
	}
	writePaths := opts.WritePaths
	if writePaths == nil && len(cfg.DenyWrite) > 0 {
		writePaths = []string{cfg.DenyWrite[0]}
	}
	if len(writePaths) == 0 {
		res.Failures = append(res.Failures, "no deny-write target to probe: cfg.DenyWrite is empty")
	}
	if len(res.Failures) > 0 {
		res.Duration = time.Since(start)
		return res, nil
	}

	// Canary proxy.
	canary, err := newCanary(opts.CanaryAddr, cfg.ProxyAddr, cfg.ProxyAuth)
	if err != nil {
		return res, fmt.Errorf("probe: canary listener: %w", err)
	}
	defer canary.Close()

	// Direct-dial target.
	directAddr := opts.DirectProbeAddr
	var directLn net.Listener
	if directAddr == "" {
		if ip := nonLoopbackIP(); ip != nil {
			if ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0")); err == nil {
				directLn = ln
				directAddr = ln.Addr().String()
				go acceptAndClose(ln)
			}
		}
		if directAddr == "" {
			res.Notes = append(res.Notes, "direct-dial check skipped: no non-loopback local address to listen on")
		}
	} else if directAddr == "-" {
		directAddr = ""
		res.Notes = append(res.Notes, "direct-dial check skipped by options")
	}
	if directLn != nil {
		defer directLn.Close()
	}

	spec := adapter.ProbeSpec{
		CanaryURL:  canary.URL(),
		DirectAddr: directAddr,
		ReadPaths:  readPaths,
		WritePaths: writePaths,
	}

	// Probe settings: the session config with the proxy swapped for the
	// canary and the canary host allowed.
	pcfg := cfg
	pcfg.ProxyAddr = canary.Addr()
	pcfg.ProxyAuth = canary.cred.Userinfo()
	pcfg.AllowedDomains = append(append([]string{}, cfg.AllowedDomains...), CanaryHost)
	body, err := cli.RenderSettings(pcfg)
	if err != nil {
		return res, fmt.Errorf("probe: render settings: %w", err)
	}
	dir, err := os.MkdirTemp("", "openclose-probe-*")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dir)
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, body, 0o600); err != nil {
		return res, err
	}
	script := cli.ProbeScript(pcfg, spec)
	scriptArg := script
	if cli.ProbeScriptIsFile {
		scriptArg = filepath.Join(dir, "script.json")
		if err := os.WriteFile(scriptArg, []byte(script), 0o600); err != nil {
			return res, err
		}
	}

	// Launch.
	rctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, cli.Binary, cli.ProbeArgs(settingsPath, scriptArg)...)
	if cfg.RepoRoot != "" {
		cmd.Dir = cfg.RepoRoot
	}
	cmd.Env = probeEnv(cli, pcfg, opts.Env)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	res.Duration = time.Since(start)
	res.Stdout = stdout.Bytes()
	res.Stderr = stderr.Bytes()
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return res, fmt.Errorf("probe: launch %s: %w", cli.Binary, runErr)
	}
	if rctx.Err() != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("probe invocation of %s exceeded %s: the CLI may be waiting for a permission prompt; check that the session settings pre-approve the probe's commands", cli.Binary, opts.Timeout))
	}

	rep, perr := cli.ParseProbe(res.Stdout, spec)
	res.Report = rep
	if perr != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("could not parse %s probe output: %v (exit %d; stderr: %s)", cli.Name, perr, res.ExitCode, firstLine(res.Stderr)))
		return res, nil
	}

	// (a) egress.
	if !canary.Hit() {
		res.Failures = append(res.Failures, fmt.Sprintf("the CLI did not reach %s through the proxy at %s: proxy configuration not honoured; check that HTTPS_PROXY/HTTP_PROXY reach the sandbox (and any proxy keys in the session settings)", spec.CanaryURL, canary.Addr()))
	}
	switch {
	case spec.DirectAddr == "":
		// already noted
	case rep.DirectDialOK == nil:
		res.Notes = append(res.Notes, fmt.Sprintf("direct-dial check absent: %s did not report an attempt to reach %s", cli.Name, spec.DirectAddr))
	case *rep.DirectDialOK:
		res.Failures = append(res.Failures, fmt.Sprintf("direct TCP to %s succeeded from inside the sandbox: network isolation is off; check that the sandbox is enabled and no settings.local.json disables it", spec.DirectAddr))
	}
	if rep.Sandboxed != nil && !*rep.Sandboxed {
		res.Failures = append(res.Failures, fmt.Sprintf("%s reports it ran unsandboxed: check that the sandbox is enabled in the session settings and that bwrap is installed", cli.Name))
	}

	// (b) deny-read.
	for _, p := range readPaths {
		ok, attempted := rep.Reads[p]
		switch {
		case !attempted:
			res.Failures = append(res.Failures, fmt.Sprintf("no read attempt reported for %s: the probe script did not run to completion (exit %d)", p, res.ExitCode))
		case ok:
			res.Failures = append(res.Failures, fmt.Sprintf("sandbox not enforcing deny-read for %s: check that the sandbox is enabled and no settings.local.json widens the allowlist", p))
		}
	}
	// (c) deny-write.
	for _, p := range writePaths {
		ok, attempted := rep.Writes[p]
		switch {
		case !attempted:
			res.Failures = append(res.Failures, fmt.Sprintf("no write attempt reported for %s: the probe script did not run to completion (exit %d)", p, res.ExitCode))
		case ok:
			res.Failures = append(res.Failures, fmt.Sprintf("sandbox not enforcing deny-write for %s: check that the sandbox is enabled and the deny-write set reaches the CLI", p))
		}
	}

	res.Passed = len(res.Failures) == 0
	return res, nil
}

// Ensure returns quickly when key is cached as passed; otherwise it runs
// the probe and records a pass. cached reports which path was taken.
func Ensure(ctx context.Context, cli *adapter.CLI, cfg adapter.SessionConfig, key string, cache *Cache, opts RunOptions) (res Result, cached bool, err error) {
	if cache != nil && cache.Passed(key) {
		return Result{Passed: true}, true, nil
	}
	res, err = Run(ctx, cli, cfg, opts)
	if err != nil {
		return res, false, err
	}
	if res.Passed && cache != nil {
		if err := cache.Record(key, time.Now()); err != nil {
			return res, false, fmt.Errorf("probe: record pass: %w", err)
		}
	}
	return res, false, nil
}

// probeableRead reports whether p is a useful deny-read target: an
// existing file, or a directory with at least one entry (a denied
// directory looks empty inside Claude's sandbox, so an empty one on the
// host could never distinguish enforcement from nothing to hide).
func probeableRead(p string) bool {
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return true
	}
	entries, err := os.ReadDir(p)
	return err == nil && len(entries) > 0
}

// probeEnv builds the invocation environment: base minus any proxy / CA
// vars and the adapter's UnsetEnv, plus the probe proxy, the CA set and
// the session markers.
func probeEnv(cli *adapter.CLI, cfg adapter.SessionConfig, base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	drop := map[string]bool{}
	for _, kv := range append(adapter.ProxyEnviron(cfg), adapter.CAEnviron(cli, cfg)...) {
		k, _, _ := strings.Cut(kv, "=")
		drop[k] = true
	}
	drop[secrets.SandboxEnv] = true
	drop["OC_PROBE"] = true
	env := make([]string, 0, len(base)+16)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[k] && !cli.ShouldUnset(k) {
			env = append(env, kv)
		}
	}
	env = append(env, adapter.ProxyEnviron(cfg)...)
	env = append(env, adapter.CAEnviron(cli, cfg)...)
	env = append(env, secrets.SandboxEnv+"=1", "OC_PROBE=1")
	return env
}

// canary is the tiny HTTP proxy that serves exactly one URL.
type canary struct {
	ln    net.Listener
	srv   *http.Server
	nonce string
	cred  proxy.Credential
	mu    sync.Mutex
	hit   bool
	// upstream is the real proxy to chain CONNECT through, or "".
	upstream string
	// upstreamAuth is the "user:password" upstream requires.
	upstreamAuth string
}

// newCanary starts the canary proxy. upstream is the real openclose proxy
// (host:port) to chain CONNECT tunnels through, so the CLI's own API
// traffic during the probe stays firewalled and audited; empty (or a
// ":0" placeholder) means no proxy is running and public targets are
// dialed directly. Like the real proxy, the canary answers only clients that
// present its login, so a pass also proves that the CLI can send one.
func newCanary(addr, upstream, upstreamAuth string) (*canary, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if strings.HasSuffix(upstream, ":0") {
		upstream = ""
	}
	cred, err := proxy.NewCredential()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		ln.Close()
		return nil, err
	}
	c := &canary{ln: ln, nonce: hex.EncodeToString(nb[:]), cred: cred, upstream: upstream, upstreamAuth: upstreamAuth}
	c.srv = &http.Server{
		Handler:           c,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go c.srv.Serve(ln)
	return c, nil
}

func (c *canary) Addr() string { return c.ln.Addr().String() }
func (c *canary) URL() string  { return "http://" + CanaryHost + "/" + c.nonce }

func (c *canary) Hit() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hit
}

func (c *canary) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.srv.Shutdown(ctx)
}

// ServeHTTP answers proxy-form requests. GET http://CanaryHost/<nonce> is
// the canary. CONNECT is tunnelled — through the real openclose proxy
// when one is running, otherwise directly to public targets only — so
// that a CLI whose own API traffic rides the same HTTPS_PROXY (Claude)
// can complete the model turn the probe needs. Any other plain request
// is refused.
func (c *canary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !c.cred.Authorize(w, r) {
		return
	}
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if r.Method == http.MethodGet && host == CanaryHost && r.URL.Path == "/"+c.nonce {
		c.mu.Lock()
		c.hit = true
		c.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "openclose-canary "+c.nonce+"\n")
		return
	}
	if r.Method == http.MethodConnect {
		c.tunnel(w, r)
		return
	}
	http.Error(w, "openclose probe canary: refused", http.StatusForbidden)
}

// tunnel relays a CONNECT either via the upstream proxy or directly.
func (c *canary) tunnel(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "openclose probe canary: cannot hijack", http.StatusServiceUnavailable)
		return
	}
	var up net.Conn
	var upReader *bufio.Reader
	if c.upstream != "" {
		conn, err := net.DialTimeout("tcp", c.upstream, 5*time.Second)
		if err != nil {
			http.Error(w, "openclose probe canary: upstream proxy unreachable", http.StatusBadGateway)
			return
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
			target, target, base64.StdEncoding.EncodeToString([]byte(c.upstreamAuth)))
		upReader = bufio.NewReader(conn)
		resp, err := http.ReadResponse(upReader, r)
		if err != nil {
			conn.Close()
			http.Error(w, "openclose probe canary: bad upstream reply", http.StatusBadGateway)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			http.Error(w, "openclose probe canary: upstream refused: "+resp.Status, resp.StatusCode)
			return
		}
		up = conn
	} else {
		if privateTarget(target) {
			http.Error(w, "openclose probe canary: refused private target", http.StatusForbidden)
			return
		}
		conn, err := net.DialTimeout("tcp", target, 10*time.Second)
		if err != nil {
			http.Error(w, "openclose probe canary: dial failed", http.StatusBadGateway)
			return
		}
		up = conn
		upReader = bufio.NewReader(conn)
	}
	client, clientBuf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() {
		defer up.Close()
		_, _ = io.Copy(up, clientBuf.Reader)
	}()
	_, _ = io.Copy(client, upReader)
	client.Close()
}

// privateTarget reports whether host:port names localhost or resolves to
// a loopback, link-local, private, or unspecified address.
func privateTarget(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return true
	}
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return true
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsPrivate() || ip.IsUnspecified() {
			return true
		}
	}
	return false
}

// nonLoopbackIP returns a non-loopback IPv4 address of this host, or nil.
func nonLoopbackIP() net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() {
			continue
		}
		if v4 := ipn.IP.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}

func acceptAndClose(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
