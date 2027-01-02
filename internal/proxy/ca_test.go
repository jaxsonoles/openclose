package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnsureCAGeneratesAndReloads(t *testing.T) {
	dir := t.TempDir()
	key, cert, bundle := filepath.Join(dir, "ca.key"), filepath.Join(dir, "ca.pem"), filepath.Join(dir, "bundle.pem")
	ca, err := EnsureCA(key, cert, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Leaf.IsCA || ca.Leaf.Subject.CommonName != caCommonName || ca.Leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Errorf("CA cert = %+v", ca.Leaf.Subject)
	}
	if ca.Leaf.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("CA key algorithm = %v", ca.Leaf.PublicKeyAlgorithm)
	}
	if until := time.Until(ca.Leaf.NotAfter); until < 9*365*24*time.Hour {
		t.Errorf("CA validity too short: %v", until)
	}
	for path, want := range map[string]os.FileMode{key: 0o600, cert: 0o644, bundle: 0o644} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %o want %o", path, fi.Mode().Perm(), want)
		}
	}
	// Bundle ends with our CA and (on Linux) starts with the system bundle.
	b, _ := os.ReadFile(bundle)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Leaf.Raw})
	if !strings.HasSuffix(string(b), string(caPEM)) {
		t.Error("bundle does not end with the openclose CA")
	}
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/etc/ssl/certs/ca-certificates.crt"); err == nil && len(b) <= len(caPEM) {
			t.Error("bundle does not include the system CAs")
		}
	}
	// Second call reloads the same CA.
	again, err := EnsureCA(key, cert, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Leaf.Equal(ca.Leaf) {
		t.Error("CA regenerated instead of reloaded")
	}
}

func TestLeafCache(t *testing.T) {
	ca, err := generateCA("", "")
	if err != nil {
		t.Fatal(err)
	}
	cache := newLeafCache(&ca)
	a, err := cache.get("api.stripe.example")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := cache.get("api.stripe.example")
	if a != b {
		t.Error("leaf not cached")
	}
	ip, _ := cache.get("93.184.216.34")
	if len(ip.Leaf.IPAddresses) != 1 || !ip.Leaf.IPAddresses[0].Equal(net.ParseIP("93.184.216.34")) {
		t.Errorf("IP leaf SANs = %v", ip.Leaf.IPAddresses)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Leaf)
	if _, err := a.Leaf.Verify(x509.VerifyOptions{DNSName: "api.stripe.example", Roots: pool}); err != nil {
		t.Errorf("leaf does not verify: %v", err)
	}
	if a.Leaf.PublicKeyAlgorithm != x509.ECDSA || len(a.Certificate) != 2 {
		t.Errorf("leaf = alg %v chain %d", a.Leaf.PublicKeyAlgorithm, len(a.Certificate))
	}
	if _, ok := a.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Error("leaf key is not ECDSA")
	}
}

func TestIsPrivateIP(t *testing.T) {
	priv := []string{"127.0.0.1", "127.5.5.5", "::1", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "fe80::1", "fc00::1", "fd12::1", "0.0.0.0", "::ffff:10.0.0.1",
		"100.64.0.1", "100.100.100.200", "100.127.255.255", "::ffff:100.64.0.1", "0.1.2.3", "224.0.0.1", "239.255.255.250", "255.255.255.255", "240.0.0.1",
		"192.0.0.192", "168.63.129.16", "::", "ff02::1", "ff0e::1", "fec0::1", "febf::1", "fd00:ec2::254", "fd7a:115c:a1e0::1", "::127.0.0.1",
		"64:ff9b::10.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::100.64.0.1", "64:ff9b:1::1", "::ffff:0:127.0.0.1", "2002:7f00:1::1", "2002:a9fe:a9fe::1", "2001::1"}
	pub := []string{"8.8.8.8", "172.32.0.1", "93.184.216.34", "2606:4700::1111",
		"100.63.255.255", "100.128.0.1", "1.0.0.1", "192.0.1.1", "223.255.255.255", "2001:4860:4860::8888", "64:ff9b::8.8.8.8", "::ffff:8.8.8.8", "2002:808:808::1"}
	for _, s := range priv {
		if !IsPrivateIP(net.ParseIP(s)) {
			t.Errorf("%s should be private", s)
		}
	}
	for _, s := range pub {
		if IsPrivateIP(net.ParseIP(s)) {
			t.Errorf("%s should be public", s)
		}
	}
}

func TestResolveDestination(t *testing.T) {
	p := &Proxy{opts: Options{HostMap: map[string]string{"mapped.example": "127.0.0.1:1"}}}
	ctx := t.Context()
	if _, err := p.resolveDestination(ctx, "localhost:443", "443"); err == nil {
		t.Error("localhost allowed")
	}
	if _, err := p.resolveDestination(ctx, "[::1]:443", "443"); err == nil {
		t.Error("::1 allowed")
	}
	d, err := p.resolveDestination(ctx, "Mapped.Example.", "443")
	if err != nil || d.dialAddr != "127.0.0.1:1" || d.host != "mapped.example" || d.port != "443" {
		t.Errorf("mapped: %+v %v", d, err)
	}
	d, err = p.resolveDestination(ctx, "93.184.216.34:8443", "443")
	if err != nil || d.display("https") != "93.184.216.34:8443" || len(d.ips) != 1 {
		t.Errorf("ip literal: %+v %v", d, err)
	}
	if d.display("https") == "93.184.216.34" {
		t.Error("non-default port dropped from display")
	}
}

// Only checked addresses are dialled, also when the transport asks for one
// that no request pinned.
func TestDialUpstreamChecksAddress(t *testing.T) {
	var dialed []string
	p := &Proxy{opts: Options{DialOverride: func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, errors.New("test")
	}}}
	for _, addr := range []string{"100.64.0.1:443", "[64:ff9b::a00:1]:443", "0.1.2.3:443"} {
		var private *errPrivateAddress
		if _, err := p.dialUpstream(t.Context(), "tcp", addr); !errors.As(err, &private) {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// A pinned destination is dialled by address; its name is not resolved again.
	ctx := withDestination(t.Context(), &destination{host: "pinned.example", port: "443", ips: []net.IP{net.ParseIP("93.184.216.34")}})
	_, _ = p.dialUpstream(ctx, "tcp", "pinned.example:443")
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Errorf("dialed %v", dialed)
	}
}

func TestPeerProcessName(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	self, _ := os.ReadFile("/proc/self/comm")
	if got := peerProcessName(server.RemoteAddr(), server.LocalAddr()); got != strings.TrimSpace(string(self)) {
		t.Errorf("peerProcessName = %q want %q", got, strings.TrimSpace(string(self)))
	}
	// Garbage input is harmless.
	if got := peerProcessName(&net.UnixAddr{}, &net.UnixAddr{}); got != "" {
		t.Errorf("unix addr = %q", got)
	}
}
