package proxy

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// rawRequest sends req to the proxy as is and returns the response.
func (h *harness) rawRequest(req string) (*http.Response, string) {
	h.t.Helper()
	conn, err := net.Dial("tcp", h.proxy.Addr())
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		h.t.Fatal(err)
	}
	method, _, _ := strings.Cut(req, " ")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if method == http.MethodConnect && resp.StatusCode == 200 {
		return resp, "" // the body would be the tunnel
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestProxyRequiresCredential(t *testing.T) {
	h := newHarness(t)
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	good := h.proxy.Credential().Userinfo()
	last := "0"
	if strings.HasSuffix(good, last) {
		last = "1"
	}
	bad := map[string]string{
		"none":           "",
		"empty":          basic(""),
		"empty password": basic("openclose:"),
		"last byte off":  basic(good[:len(good)-1] + last),
		"prefix":         basic(good[:len(good)-1]),
		"wrong scheme":   "Bearer " + strings.TrimPrefix(h.login(), "Basic "),
		"no scheme":      strings.TrimPrefix(h.login(), "Basic "),
	}
	requests := map[string]string{
		"CONNECT": "CONNECT api.stripe.example:443 HTTP/1.1\r\nHost: api.stripe.example:443\r\n",
		"plain":   "GET http://plain.example/?k=OC_SECRET_PLAIN_KEY HTTP/1.1\r\nHost: plain.example\r\n",
	}
	for what, auth := range bad {
		for form, req := range requests {
			if auth != "" {
				req += "Proxy-Authorization: " + auth + "\r\n"
			}
			resp, body := h.rawRequest(req + "\r\n")
			if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != `Basic realm="openclose"` {
				t.Errorf("%s, %s: status %d, challenge %q", form, what, resp.StatusCode, resp.Header.Get("Proxy-Authenticate"))
			}
			if strings.Contains(body, good) {
				t.Errorf("%s, %s: the 407 gives the credential away", form, what)
			}
		}
	}
	h.noRecv()
	if n := h.rec.count(); n != 0 {
		t.Errorf("%d audit rows for unauthenticated requests", n)
	}
	if resp, _ := h.rawRequest(requests["CONNECT"] + "Proxy-Authorization: " + h.login() + "\r\n\r\n"); resp.StatusCode != 200 {
		t.Errorf("right credential: status %d", resp.StatusCode)
	}
}

func TestCredentialIsPerProxy(t *testing.T) {
	a, err := NewCredential()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewCredential()
	if err != nil {
		t.Fatal(err)
	}
	if a.Userinfo() == b.Userinfo() || len(a.Userinfo()) < 64 {
		t.Errorf("credentials %q and %q", a.Userinfo(), b.Userinfo())
	}
}

func TestProxyCredentialNotForwardedOrLogged(t *testing.T) {
	h := newHarness(t)
	c := h.client(h.caPool)
	// Inside the tunnel too: some clients repeat the header there.
	stray := map[string]string{"Proxy-Authorization": h.login()}
	do(t, c, "GET", "https://api.stripe.example/a", "", stray)
	do(t, c, "GET", "http://plain.example/b", "", nil)
	do(t, c, "GET", "https://evil.example/c", "", map[string]string{"X-K": stripeVal}) // refused
	do(t, c, "GET", "http://plain.example/d", "", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	for range 3 {
		if got := h.recv(); got.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("upstream of %s got the credential", got.URI)
		}
	}
	h.rec.wait(t, 4)
	h.rec.mu.Lock()
	seen := fmt.Sprintf("%+v", h.rec.rows) + h.logBuf.String()
	h.rec.mu.Unlock()
	_, password, _ := strings.Cut(h.proxy.Credential().Userinfo(), ":")
	if strings.Contains(seen, password) || strings.Contains(seen, strings.TrimPrefix(h.login(), "Basic ")) {
		t.Errorf("credential in the audit rows or the log:\n%s", seen)
	}
}

// The clients take the login from the proxy URL in their environment. git
// waits for the 407 challenge first, so it also covers that path.
func TestRealClientsSendCredential(t *testing.T) {
	for name, args := range map[string][]string{
		"curl": {"-sS", "-o", os.DevNull, "http://plain.example/curl"},
		"git":  {"-c", "credential.helper=", "ls-remote", "http://plain.example/git"},
	} {
		t.Run(name, func(t *testing.T) {
			bin, err := exec.LookPath(name)
			if err != nil {
				t.Skip(name + " not installed")
			}
			h := newHarness(t)
			cmd := exec.Command(bin, args...)
			cmd.Env = append(os.Environ(), "http_proxy="+h.proxyURL.String(), "HTTP_PROXY="+h.proxyURL.String(),
				"NO_PROXY=", "no_proxy=", "GIT_TERMINAL_PROMPT=0")
			out, _ := cmd.CombinedOutput() // git fails: the upstream is no repository
			select {
			case got := <-h.received:
				if !strings.HasPrefix(got.URI, "/"+name) || got.Header.Get("Proxy-Authorization") != "" {
					t.Errorf("upstream got %s with %v", got.URI, got.Header)
				}
			case <-time.After(3 * time.Second):
				t.Errorf("no request arrived: %s", out)
			}
		})
	}
}
