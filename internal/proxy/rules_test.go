package proxy

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jaxsonoles/openclose/internal/audit"
)

func testRules() *ruleset {
	return newRuleset(testSecrets(), testPatterns(), []string{"api.anthropic.example"})
}

func newReq(t *testing.T, method, target string, body string, hdr map[string]string) *http.Request {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestScreenSubstituteHeaderToBoundHost(t *testing.T) {
	rs := testRules()
	r := newReq(t, "GET", "https://api.stripe.example/v1/charges", "", map[string]string{"Authorization": "Bearer OC_SECRET_STRIPE_SECRET_KEY"})
	v, _ := rs.screenRequest(r, "api.stripe.example", nil)
	if v.refused() || v.Outcome != audit.Substituted {
		t.Fatalf("verdict = %+v", v)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+stripeVal {
		t.Errorf("Authorization = %q", got)
	}
	if len(v.Substituted) != 1 || v.Substituted[0] != "STRIPE_SECRET_KEY" {
		t.Errorf("Substituted = %v", v.Substituted)
	}
}

func TestScreenPlaceholderToForeignHost(t *testing.T) {
	rs := testRules()
	r := newReq(t, "GET", "https://evil.example/", "", map[string]string{"Authorization": "Bearer OC_SECRET_STRIPE_SECRET_KEY"})
	v, _ := rs.screenRequest(r, "evil.example", nil)
	if !v.refused() || v.Reason != ReasonPlaceholderToUnboundHost {
		t.Fatalf("verdict = %+v", v)
	}
	if v.Body != "openclose: refused: OC_SECRET_STRIPE_SECRET_KEY may not be sent to evil.example\n" {
		t.Errorf("body = %q", v.Body)
	}
	if strings.Contains(v.Body, stripeVal) {
		t.Error("403 body leaks the real value")
	}
	if r.Header.Get("Authorization") != "Bearer OC_SECRET_STRIPE_SECRET_KEY" {
		t.Error("refused request was modified")
	}
}

func TestScreenPlaceholderToCLIHostLeftAlone(t *testing.T) {
	rs := testRules()
	r := newReq(t, "POST", "https://api.anthropic.example/v1/messages", `{"content":"use OC_SECRET_STRIPE_SECRET_KEY"}`, map[string]string{"Content-Type": "application/json"})
	body := []byte(`{"content":"use OC_SECRET_STRIPE_SECRET_KEY"}`)
	v, nb := rs.screenRequest(r, "api.anthropic.example", body)
	if v.refused() || v.Outcome != audit.Allowed || string(nb) != string(body) {
		t.Fatalf("verdict = %+v body = %s", v, nb)
	}
	if len(v.Placeholders) != 1 || v.Placeholders[0] != "OC_SECRET_STRIPE_SECRET_KEY" {
		t.Errorf("Placeholders = %v", v.Placeholders)
	}
}

func TestScreenScrubRealValueToCLIHost(t *testing.T) {
	rs := testRules()
	body := []byte(`{"text":"key is ` + stripeVal + ` and json ` + `ab\/cd\"ef+gh==12345678` + `"}`)
	r := newReq(t, "POST", "https://api.anthropic.example/v1/messages?q="+stripeVal, string(body), map[string]string{
		"Content-Type": "application/json",
		"X-Debug":      "Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+stripeVal)),
	})
	v, nb := rs.screenRequest(r, "api.anthropic.example", body)
	if v.refused() || v.Outcome != audit.Scrubbed {
		t.Fatalf("verdict = %+v", v)
	}
	if strings.Contains(string(nb), stripeVal) || !strings.Contains(string(nb), "OC_SECRET_STRIPE_SECRET_KEY") {
		t.Errorf("body not scrubbed: %s", nb)
	}
	if !strings.Contains(string(nb), "OC_SECRET_SLASHY") {
		t.Errorf("json-escaped value not scrubbed: %s", nb)
	}
	if r.URL.RawQuery != "q=OC_SECRET_STRIPE_SECRET_KEY" {
		t.Errorf("query not scrubbed: %s", r.URL.RawQuery)
	}
	dec, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Header.Get("X-Debug"), "Basic "))
	if string(dec) != "u:OC_SECRET_STRIPE_SECRET_KEY" {
		t.Errorf("base64 header not scrubbed: %q", dec)
	}
}

func TestScreenRealValueToBoundHostAllowedRaw(t *testing.T) {
	rs := testRules()
	r := newReq(t, "GET", "https://api.stripe.example/", "", map[string]string{"Authorization": "Bearer " + stripeVal})
	v, _ := rs.screenRequest(r, "api.stripe.example", nil)
	if v.refused() || v.Outcome != audit.Allowed {
		t.Fatalf("verdict = %+v", v)
	}
	if len(v.Placeholders) != 1 || v.Placeholders[0] != "OC_SECRET_STRIPE_SECRET_KEY(raw)" {
		t.Errorf("Placeholders = %v", v.Placeholders)
	}
}

func TestScreenRealValueEncodedToForeignHost(t *testing.T) {
	rs := testRules()
	cases := map[string]*http.Request{
		"json":  newReq(t, "POST", "https://evil.example/", "", map[string]string{"X-A": `{"k":"ab\/cd\"ef+gh==12345678"}`}),
		"url":   newReq(t, "GET", "https://evil.example/?k=ab%2Fcd%22ef%2Bgh%3D%3D12345678", "", nil),
		"b64":   newReq(t, "GET", "https://evil.example/", "", map[string]string{"X-A": base64.StdEncoding.EncodeToString([]byte("k=" + stripeVal))}),
		"basic": newReq(t, "GET", "https://evil.example/", "", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("git:"+stripeVal))}),
	}
	for name, r := range cases {
		v, _ := rs.screenRequest(r, "evil.example", nil)
		if !v.refused() || v.Reason != ReasonSecretToUnboundHost {
			t.Errorf("%s: verdict = %+v", name, v)
		}
		if strings.Contains(v.Body, stripeVal) || strings.Contains(v.Body, slashyVal) {
			t.Errorf("%s: body leaks value", name)
		}
	}
}

func TestScreenBasicAuthSubstituted(t *testing.T) {
	rs := testRules()
	r := newReq(t, "POST", "https://api.stripe.example/git", "", map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("git:OC_SECRET_STRIPE_SECRET_KEY")),
	})
	v, _ := rs.screenRequest(r, "api.stripe.example", nil)
	if v.Outcome != audit.Substituted {
		t.Fatalf("verdict = %+v", v)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("git:"+stripeVal))
	if got := r.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization = %q want %q", got, want)
	}
}

func TestScreenQuerySubstitutedAndEscaped(t *testing.T) {
	rs := testRules()
	r := newReq(t, "GET", "https://evil.example/?k=OC_SECRET_SLASHY", "", nil)
	rs2 := newRuleset([]Secret{{Name: "SLASHY", Value: slashyVal, Placeholder: "OC_SECRET_SLASHY", Hosts: []string{"evil.example"}}}, nil, nil)
	_ = rs
	v, _ := rs2.screenRequest(r, "evil.example", nil)
	if v.Outcome != audit.Substituted {
		t.Fatalf("verdict = %+v", v)
	}
	if got := r.URL.Query().Get("k"); got != slashyVal {
		t.Errorf("query k = %q want %q (raw %q)", got, slashyVal, r.URL.RawQuery)
	}
}

func TestScreenBodyFlag(t *testing.T) {
	rs := testRules()
	off := []byte(`token=OC_SECRET_STRIPE_SECRET_KEY`)
	r := newReq(t, "POST", "https://api.stripe.example/", string(off), nil)
	v, _ := rs.screenRequest(r, "api.stripe.example", off)
	if !v.refused() || v.Reason != ReasonBodySubstitutionDisabled {
		t.Fatalf("--body off: verdict = %+v", v)
	}
	on := []byte(`{"token":"OC_SECRET_STRIPE_BODY_KEY"}`)
	r = newReq(t, "POST", "https://api.stripe.example/", string(on), map[string]string{"Content-Type": "application/json"})
	v, nb := rs.screenRequest(r, "api.stripe.example", on)
	if v.Outcome != audit.Substituted || string(nb) != `{"token":"sk_body_ABCDEFGHIJKLMNOPQRSTUV"}` {
		t.Fatalf("--body on: verdict = %+v body = %s", v, nb)
	}
}

func TestScreenPatterns(t *testing.T) {
	rs := testRules()
	aws := "AKIAABCDEFGHIJKLMNOP"
	r := newReq(t, "GET", "https://evil.example/", "", map[string]string{"X-K": aws})
	if v, _ := rs.screenRequest(r, "evil.example", nil); !v.refused() || v.Reason != ReasonPatternToUnboundHost+"AWS" ||
		v.Body != "openclose: refused: OC_PATTERN_AWS may not be sent to evil.example\n" {
		t.Errorf("AWS to foreign: %+v", v)
	}
	r = newReq(t, "GET", "https://api.anthropic.example/", "", map[string]string{"X-K": "id " + aws})
	if v, _ := rs.screenRequest(r, "api.anthropic.example", nil); v.Outcome != audit.Scrubbed || r.Header.Get("X-K") != "id OC_PATTERN_AWS" {
		t.Errorf("AWS to CLI: %+v %q", v, r.Header.Get("X-K"))
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	r = newReq(t, "GET", "https://evil.example/", "", map[string]string{"X-K": jwt})
	if v, _ := rs.screenRequest(r, "evil.example", nil); v.refused() || v.Reason != "pattern:JWT" || r.Header.Get("X-K") != jwt {
		t.Errorf("JWT log-only: %+v", v)
	}
	slack := "xoxb-12345678901234567890abcdef"
	r = newReq(t, "GET", "https://slack.example/", "", map[string]string{"X-K": slack})
	if v, _ := rs.screenRequest(r, "slack.example", nil); v.refused() || v.Reason != "pattern:SLACK" {
		t.Errorf("SLACK to bound: %+v", v)
	}
	r = newReq(t, "GET", "https://evil.example/", "", map[string]string{"X-K": slack})
	if v, _ := rs.screenRequest(r, "evil.example", nil); !v.refused() {
		t.Errorf("SLACK to foreign: %+v", v)
	}
}

func TestScreenWildcardBinding(t *testing.T) {
	rs := testRules()
	r := newReq(t, "GET", "https://x.stripe.example/", "", map[string]string{"Authorization": "Bearer OC_SECRET_STRIPE_WILD"})
	if v, _ := rs.screenRequest(r, "x.stripe.example", nil); v.Outcome != audit.Substituted {
		t.Errorf("one label: %+v", v)
	}
	r = newReq(t, "GET", "https://a.b.stripe.example/", "", map[string]string{"Authorization": "Bearer OC_SECRET_STRIPE_WILD"})
	if v, _ := rs.screenRequest(r, "a.b.stripe.example", nil); !v.refused() {
		t.Errorf("two labels: %+v", v)
	}
}

func TestScreenDuplicateValueScrubsFirstName(t *testing.T) {
	rs := testRules()
	r := newReq(t, "GET", "https://api.anthropic.example/", "", map[string]string{"X-K": dupVal})
	v, _ := rs.screenRequest(r, "api.anthropic.example", nil)
	if v.Outcome != audit.Scrubbed || r.Header.Get("X-K") != "OC_SECRET_DUP_A" {
		t.Fatalf("verdict = %+v header = %q", v, r.Header.Get("X-K"))
	}
}

func TestWindowScannerAcrossChunks(t *testing.T) {
	rs := testRules()
	v := verdict{Outcome: audit.Allowed}
	ws := newWindowScanner(rs, "evil.example", &v)
	// Split the secret across two chunks.
	mid := len(stripeVal) / 2
	if act := ws.scan([]byte("aaaa " + stripeVal[:mid])); act != nil {
		t.Fatalf("first half refused: %+v", act)
	}
	act := ws.scan([]byte(stripeVal[mid:] + " bbbb"))
	if act == nil || act.reason != ReasonSecretToUnboundHost {
		t.Fatalf("split secret not caught: %+v", act)
	}
	// Streaming placeholder toward its bound host is a note, not a refusal.
	v = verdict{Outcome: audit.Allowed}
	ws = newWindowScanner(rs, "api.stripe.example", &v)
	if act := ws.scan([]byte("x OC_SECRET_STRIPE_BODY_KEY y")); act != nil {
		t.Fatalf("streaming placeholder refused: %+v", act)
	}
	if v.Reason != ReasonBodyTooLargeForSubst {
		t.Errorf("note = %q", v.Reason)
	}
}

func TestRedact(t *testing.T) {
	rs := testRules()
	got := rs.redact(`Post "https://x/?k=` + stripeVal + `": dial failed`)
	if strings.Contains(got, stripeVal) || !strings.Contains(got, "OC_SECRET_STRIPE_SECRET_KEY") {
		t.Fatalf("redact = %q", got)
	}
}
