package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// destination is a resolved, checked upstream target. The IPs are pinned
// so the dial uses exactly what was checked (no DNS rebinding between the
// check and the connect).
type destination struct {
	host     string // lowercase, no port, no trailing dot
	port     string
	ips      []net.IP
	dialAddr string // HostMap override; skips the private-address check
}

func (d *destination) hostPort() string { return net.JoinHostPort(d.host, d.port) }

// display is the Host written to audit rows: bare host on the default
// port for the scheme, host:port otherwise.
func (d *destination) display(scheme string) string {
	def := "443"
	if scheme == "http" {
		def = "80"
	}
	if d.port == def {
		return d.host
	}
	return d.hostPort()
}

type ctxKey int

const destKey ctxKey = iota

func withDestination(ctx context.Context, d *destination) context.Context {
	return context.WithValue(ctx, destKey, d)
}

// errPrivateAddress is returned when a destination is, or resolves to, a
// loopback, link-local, private or otherwise non-public address.
type errPrivateAddress struct {
	host string
	ip   net.IP
}

func (e *errPrivateAddress) Error() string {
	if e.ip == nil {
		return "private address: " + e.host
	}
	return fmt.Sprintf("private address: %s (%s)", e.host, e.ip)
}

// privatePrefixes are the ranges IsPrivateIP refuses on top of what the
// netip.Addr methods know.
var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "this network"; Linux routes some of it to itself
	netip.MustParsePrefix("100.64.0.0/10"),    // shared address space: carrier NAT, Tailscale, Alibaba metadata
	netip.MustParsePrefix("168.63.129.16/32"), // Azure's host agent, a public address only VMs can reach
	netip.MustParsePrefix("192.0.0.0/24"),     // protocol assignments, Oracle Cloud metadata
	netip.MustParsePrefix("240.0.0.0/4"),      // reserved, broadcast
	netip.MustParsePrefix("::/96"),            // IPv4-compatible (deprecated)
	netip.MustParsePrefix("64:ff9b:1::/48"),   // NAT64 for local use
	netip.MustParsePrefix("2001::/32"),        // Teredo
	netip.MustParsePrefix("fec0::/10"),        // site-local (deprecated)
}

var (
	nat64Prefix     = netip.MustParsePrefix("64:ff9b::/96")
	translatedIPv4  = netip.MustParsePrefix("::ffff:0:0:0/96")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
)

// IsPrivateIP reports whether ip is anything but a public unicast address:
// loopback, link-local, private, shared, multicast, reserved or a cloud
// metadata address. An IPv6 address that stands for an IPv4 one is judged by
// that one, so public hosts stay reachable on a NAT64 network.
func IsPrivateIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	a = a.Unmap()
	b := a.As16()
	switch {
	case nat64Prefix.Contains(a), translatedIPv4.Contains(a):
		a = netip.AddrFrom4([4]byte(b[12:16]))
	case sixToFourPrefix.Contains(a):
		a = netip.AddrFrom4([4]byte(b[2:6]))
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return true
	}
	for _, p := range privatePrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isLocalhostName(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func isLoopbackHost(host string) bool {
	return isLocalhostName(host) || net.ParseIP(host).IsLoopback()
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.Trim(host, "[]")
}

// resolveDestination splits hostport, applies HostMap, and — for real
// hosts — resolves once and refuses private addresses.
func (p *Proxy) resolveDestination(ctx context.Context, hostport, defaultPort string) (*destination, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, defaultPort
	}
	if port == "" {
		port = defaultPort
	}
	d := &destination{host: normalizeHost(host), port: port}
	if d.host == "" {
		return nil, errors.New("empty host")
	}
	if addr, ok := p.opts.HostMap[d.host]; ok {
		d.dialAddr = addr
		return d, nil
	}
	if isLocalhostName(d.host) {
		return nil, &errPrivateAddress{host: d.host}
	}
	if ip := net.ParseIP(d.host); ip != nil {
		if IsPrivateIP(ip) {
			return nil, &errPrivateAddress{host: d.host, ip: ip}
		}
		d.ips = []net.IP{ip}
		return d, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(rctx, d.host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", d.host, err)
	}
	for _, a := range addrs {
		if IsPrivateIP(a.IP) {
			return nil, &errPrivateAddress{host: d.host, ip: a.IP}
		}
		d.ips = append(d.ips, a.IP)
	}
	if len(d.ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", d.host)
	}
	return d, nil
}

// dialUpstream is the transport's DialContext: it uses the pinned
// destination from ctx (resolving on the spot only as a fallback).
func (p *Proxy) dialUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	d, _ := ctx.Value(destKey).(*destination)
	if d == nil || d.hostPort() != addr {
		var err error
		d, err = p.resolveDestination(ctx, addr, "443")
		if err != nil {
			return nil, err
		}
	}
	dial := p.opts.DialOverride
	if dial == nil {
		dial = (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	}
	if d.dialAddr != "" {
		return dial(ctx, network, d.dialAddr)
	}
	var lastErr error
	for _, ip := range d.ips {
		c, err := dial(ctx, network, net.JoinHostPort(ip.String(), d.port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no address to dial")
	}
	return nil, lastErr
}
