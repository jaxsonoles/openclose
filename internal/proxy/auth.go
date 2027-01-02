package proxy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// Credential is the random login a client must present, as HTTP Basic
// Proxy-Authorization, before the proxy does anything for it. A loopback
// port is open to every user of the machine; the credential is what limits
// the proxy to the session it was started for.
type Credential struct{ userinfo string }

// NewCredential returns a fresh credential. Each listener makes its own and
// it is never written to disk.
func NewCredential() (Credential, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return Credential{}, fmt.Errorf("proxy credential: %w", err)
	}
	return Credential{userinfo: "openclose:" + hex.EncodeToString(b[:])}, nil
}

// Userinfo is the "user:password" part of the proxy URL. It needs no
// escaping. Hand it to clients through their environment only: process
// arguments are visible to every user.
func (c Credential) Userinfo() string { return c.userinfo }

// Authorize reports whether r carries the credential and removes the header,
// so that nothing behind this check can forward or log it. Otherwise it
// answers 407 with the challenge that clients such as git wait for before
// they send a login.
func (c Credential) Authorize(w http.ResponseWriter, r *http.Request) bool {
	scheme, got, _ := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	r.Header.Del("Proxy-Authorization")
	want := base64.StdEncoding.EncodeToString([]byte(c.userinfo))
	if c.userinfo != "" && strings.EqualFold(scheme, "Basic") &&
		subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(want)) == 1 {
		return true
	}
	w.Header().Set("Proxy-Authenticate", `Basic realm="openclose"`)
	http.Error(w, "openclose: this proxy needs the session's login; use the full proxy URL that openclose set or printed",
		http.StatusProxyAuthRequired)
	return false
}
