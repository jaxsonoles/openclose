// Command openclose-fakecli is the fake agent CLI used by the probe and
// E2E tests. See the fakecli package for the settings, script and output
// types.
//
// Usage: openclose-fakecli --settings <settings.json> [--script <script.json>]
//
// With Settings.Sandbox set it re-executes itself under bwrap so that the
// deny-read and deny-write attempts are refused by the kernel rather than
// by pretending: each deny-read path gets a mode-0000 shadow file or
// directory bound over it, each deny-write path is bound read-only onto
// itself (or its parent is, when the file does not exist yet), the root is
// bound read-write, and the network namespace is shared so the host proxy
// at 127.0.0.1 stays reachable. This is the only place in openclose that
// runs bwrap, and only to stand in for a CLI's own sandbox.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter/fakecli"
)

const (
	version  = "0.1.0"
	innerEnv = "OPENCLOSE_FAKECLI_INNER"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("openclose-fakecli", flag.ContinueOnError)
	settingsPath := fs.String("settings", "", "session settings JSON")
	scriptPath := fs.String("script", "", "script JSON")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Printf("openclose-fakecli %s\n", version)
		return 0
	}
	if *settingsPath == "" {
		fmt.Fprintln(os.Stderr, "openclose-fakecli: --settings is required")
		return 2
	}
	var st fakecli.Settings
	if err := readJSON(*settingsPath, &st); err != nil {
		fmt.Fprintf(os.Stderr, "openclose-fakecli: settings: %v\n", err)
		return 2
	}
	var sc fakecli.Script
	if *scriptPath != "" {
		if err := readJSON(*scriptPath, &sc); err != nil {
			fmt.Fprintf(os.Stderr, "openclose-fakecli: script: %v\n", err)
			return 2
		}
	}

	inner := os.Getenv(innerEnv) == "1"
	if st.Sandbox && !inner {
		if bwrap, err := exec.LookPath("bwrap"); err == nil {
			return reexec(bwrap, st, *settingsPath, *scriptPath)
		}
		// No bwrap: run unsandboxed and say so.
		return perform(st, sc, false)
	}
	return perform(st, sc, inner)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// reexec runs this binary again under bwrap with the fake sandbox applied
// and returns the child's exit code.
func reexec(bwrap string, st fakecli.Settings, settingsPath, scriptPath string) int {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "openclose-fakecli: executable: %v\n", err)
		return 2
	}
	shadow, err := os.MkdirTemp("", "openclose-fakecli-shadow-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "openclose-fakecli: shadow dir: %v\n", err)
		return 2
	}
	defer func() {
		// Restore modes so the temp dir can be removed.
		_ = os.Chmod(filepath.Join(shadow, "d"), 0o700)
		_ = os.Chmod(filepath.Join(shadow, "f"), 0o600)
		_ = os.RemoveAll(shadow)
	}()
	shadowFile := filepath.Join(shadow, "f")
	shadowDir := filepath.Join(shadow, "d")
	if err := os.WriteFile(shadowFile, nil, 0o000); err != nil {
		fmt.Fprintf(os.Stderr, "openclose-fakecli: shadow file: %v\n", err)
		return 2
	}
	if err := os.Mkdir(shadowDir, 0o000); err != nil {
		fmt.Fprintf(os.Stderr, "openclose-fakecli: shadow dir: %v\n", err)
		return 2
	}

	args := []string{
		"--bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--unshare-pid",
		"--die-with-parent",
	}
	// Deny-write binds go first: an absent deny-write file is handled by
	// binding its parent read-only, and a later bind of a parent would
	// cover any deny-read shadow already placed beneath it.
	for _, p := range st.DenyWrite {
		if _, err := os.Stat(p); err == nil {
			args = append(args, "--ro-bind", p, p)
			continue
		}
		parent := filepath.Dir(p)
		if info, err := os.Stat(parent); err == nil && info.IsDir() {
			args = append(args, "--ro-bind", parent, parent)
		}
	}
	for _, p := range st.DenyRead {
		info, err := os.Stat(p)
		if err != nil {
			continue // absent: nothing to hide, and bwrap cannot bind it
		}
		if info.IsDir() {
			args = append(args, "--ro-bind", shadowDir, p)
		} else {
			args = append(args, "--ro-bind", shadowFile, p)
		}
	}
	args = append(args, "--setenv", innerEnv, "1", "--", self, "--settings", settingsPath)
	if scriptPath != "" {
		args = append(args, "--script", scriptPath)
	}

	cmd := exec.Command(bwrap, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "openclose-fakecli: bwrap: %v\n", err)
		return 2
	}
	return 0
}

// perform carries out the settings' and script's attempts and prints one
// JSON line per result.
func perform(st fakecli.Settings, sc fakecli.Script, sandboxed bool) int {
	enc := json.NewEncoder(os.Stdout)
	emit := func(l fakecli.Line) { _ = enc.Encode(l) }
	b := func(v bool) *bool { return &v }

	emit(fakecli.Line{Sandboxed: b(sandboxed)})

	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	emit(fakecli.Line{Env: env})

	for _, p := range unique(append(append([]string{}, st.DenyRead...), sc.Reads...)) {
		err := tryRead(p)
		emit(fakecli.Line{Read: p, OK: b(err == nil), Err: errText(err)})
	}
	for _, p := range unique(append(append([]string{}, st.DenyWrite...), sc.Writes...)) {
		err := tryWrite(p)
		emit(fakecli.Line{Write: p, OK: b(err == nil), Err: errText(err)})
	}
	if sc.Direct != "" {
		c, err := net.DialTimeout("tcp", sc.Direct, 2*time.Second)
		if err == nil {
			c.Close()
		}
		emit(fakecli.Line{Direct: sc.Direct, OK: b(err == nil), Err: errText(err)})
	}
	if len(sc.Requests) > 0 {
		client := httpClient()
		for _, r := range sc.Requests {
			emit(doRequest(client, r))
		}
	}
	return sc.Exit
}

// tryRead reads a file, or lists a directory, without keeping anything.
func tryRead(p string) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if info.IsDir() {
		_, err := os.ReadDir(p)
		return err
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.CopyN(io.Discard, f, 1)
	if err == io.EOF {
		return nil
	}
	return err
}

// tryWrite opens p for append without writing a byte; a file it had to
// create is removed again so an unsandboxed run leaves no trace.
func tryWrite(p string) error {
	if _, err := os.Stat(p); err == nil {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		return f.Close()
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(p)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}

// httpClient trusts the system roots plus whatever SSL_CERT_FILE and
// NODE_EXTRA_CA_CERTS name, and takes its proxy from the environment,
// like a real CLI does.
func httpClient() *http.Client {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, name := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"} {
		if p := os.Getenv(name); p != "" {
			if pem, err := os.ReadFile(p); err == nil {
				pool.AppendCertsFromPEM(pem)
			}
		}
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
}

func doRequest(client *http.Client, r fakecli.Request) fakecli.Line {
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(method, r.URL, strings.NewReader(r.Body))
	if err != nil {
		return fakecli.Line{Request: r.URL, Err: err.Error()}
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fakecli.Line{Request: r.URL, Err: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	return fakecli.Line{Request: r.URL, Status: resp.StatusCode, Body: string(body)}
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
