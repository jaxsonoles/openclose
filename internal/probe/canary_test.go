package probe

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// A hit must mean "the CLI sent the login": a CLI that cannot would only
// get 407s from the real proxy.
func TestCanaryRequiresLogin(t *testing.T) {
	c, err := newCanary("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	get := func(user *url.Userinfo) int {
		t.Helper()
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", User: user, Host: c.Addr()})}}
		resp, err := cl.Get(c.URL())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(nil); got != http.StatusProxyAuthRequired || c.Hit() {
		t.Errorf("no login: status %d, hit %v", got, c.Hit())
	}
	u, err := url.Parse("http://" + c.cred.Userinfo() + "@x")
	if err != nil {
		t.Fatal(err)
	}
	if got := get(u.User); got != http.StatusOK || !c.Hit() {
		t.Errorf("login: status %d, hit %v", got, c.Hit())
	}
}

// The CLI's login is for the canary; the real proxy behind it has its own.
func TestCanaryLogsInUpstream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		got <- req.Header.Get("Proxy-Authorization")
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\n\r\n")
	}()
	c, err := newCanary("", ln.Addr().String(), "openclose:real")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := net.Dial("tcp", c.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\nProxy-Authorization: Basic %s\r\n\r\n",
		base64.StdEncoding.EncodeToString([]byte(c.cred.Userinfo())))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("openclose:real")); <-got != want {
		t.Errorf("the upstream did not get its own login")
	}
}

// Without a proxy behind it (doctor), the canary dials by itself.
func TestCanaryRefusesPrivateTargets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	c, err := newCanary("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, target := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::ffff:127.0.0.1]:" + port, "100.64.0.1:443", "169.254.169.254:80"} {
		conn, err := net.Dial("tcp", c.Addr())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
			target, target, base64.StdEncoding.EncodeToString([]byte(c.cred.Userinfo())))
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %v %v, want 403", target, resp, err)
		}
		conn.Close()
	}
}
