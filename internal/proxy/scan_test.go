package proxy

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"testing"
)

const (
	stripeVal = "sk_live_TESTSTRIPEVALUE0123456789"
	slashyVal = `ab/cd"ef+gh==12345678`
	dupVal    = "dupvalue_ZZZZZZZZZZZZZZZZ"
)

func testSecrets() []Secret {
	return []Secret{
		{Name: "STRIPE_SECRET_KEY", Value: stripeVal, Placeholder: "OC_SECRET_STRIPE_SECRET_KEY", Hosts: []string{"api.stripe.example"}},
		{Name: "STRIPE_BODY_KEY", Value: "sk_body_ABCDEFGHIJKLMNOPQRSTUV", Placeholder: "OC_SECRET_STRIPE_BODY_KEY", Hosts: []string{"api.stripe.example"}, Body: true},
		{Name: "STRIPE_WILD", Value: "sk_wild_WWWWWWWWWWWWWWWWWWWW", Placeholder: "OC_SECRET_STRIPE_WILD", Hosts: []string{"*.stripe.example"}},
		{Name: "ANTHROPIC_API_KEY", Value: "sk-ant-api03-ANTHROPICVALUE000", Placeholder: "OC_SECRET_ANTHROPIC_API_KEY", Hosts: []string{"api.anthropic.example"}},
		{Name: "SLASHY", Value: slashyVal, Placeholder: "OC_SECRET_SLASHY"},
		{Name: "DUP_A", Value: dupVal, Placeholder: "OC_SECRET_DUP_A"},
		{Name: "DUP_B", Value: dupVal, Placeholder: "OC_SECRET_DUP_B"},
		{Name: "PLAIN_KEY", Value: "plain_PPPPPPPPPPPPPPPPPPPP", Placeholder: "OC_SECRET_PLAIN_KEY", Hosts: []string{"plain.example", "plain.localhost"}},
	}
}

func testPatterns() []Pattern {
	return []Pattern{
		{Name: "AWS", Regexp: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{Name: "JWT", Regexp: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), LogOnly: true},
		{Name: "SLACK", Regexp: regexp.MustCompile(`xoxb-[0-9A-Za-z-]{20,}`), Hosts: []string{"slack.example"}},
	}
}

func findKinds(fs []Finding, kind FindingKind, name string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Kind == kind && f.Name == name {
			out = append(out, f)
		}
	}
	return out
}

func TestScanEncodings(t *testing.T) {
	s := NewScanner(testSecrets(), testPatterns())
	cases := []struct {
		name, view, enc string
	}{
		{"raw", "Bearer " + stripeVal, EncRaw},
		{"json-escaped", `{"k":"` + `ab\/cd\"ef+gh==12345678` + `"}`, EncJSON},
		{"json-marshal", `{"k":"ab/cd\"ef+gh==12345678"}`, EncJSON},
		{"url-query", "key=" + url.QueryEscape(slashyVal), EncURL},
		{"url-lowerhex", "key=" + lowerHex(url.QueryEscape(slashyVal)), EncURL},
		{"base64-std", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+stripeVal)), EncBase64},
		{"base64-raw", "x " + base64.RawStdEncoding.EncodeToString([]byte("k="+stripeVal+"&")), EncBase64},
		{"base64-url", "t=" + base64.RawURLEncoding.EncodeToString([]byte(`{"tok":"`+stripeVal+`"}`)), EncBase64},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := s.Scan([]byte(c.view))
			var hit *Finding
			for i := range fs {
				if fs[i].Kind == FindingValue {
					hit = &fs[i]
					break
				}
			}
			if hit == nil {
				t.Fatalf("no value finding in %q", c.view)
			}
			if hit.Encoding != c.enc {
				t.Errorf("encoding = %s, want %s", hit.Encoding, c.enc)
			}
			if hit.Start < 0 || hit.End > len(c.view) || hit.Start >= hit.End {
				t.Errorf("bad span %d..%d", hit.Start, hit.End)
			}
		})
	}
}

func TestScanPlaceholdersAndPatterns(t *testing.T) {
	s := NewScanner(testSecrets(), testPatterns())
	view := []byte("Authorization: Bearer OC_SECRET_STRIPE_SECRET_KEY; other OC_SECRET_UNKNOWN_THING; aws AKIAABCDEFGHIJKLMNOP; jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
	fs := s.Scan(view)
	if ph := findKinds(fs, FindingPlaceholder, "STRIPE_SECRET_KEY"); len(ph) != 1 || ph[0].Secret == nil {
		t.Errorf("known placeholder: %+v", ph)
	}
	if ph := findKinds(fs, FindingPlaceholder, "OC_SECRET_UNKNOWN_THING"); len(ph) != 1 || ph[0].Secret != nil {
		t.Errorf("unknown placeholder: %+v", ph)
	}
	if p := findKinds(fs, FindingPattern, "AWS"); len(p) != 1 || p[0].Match != "AKIAABCDEFGHIJKLMNOP" {
		t.Errorf("AWS pattern: %+v", p)
	}
	if p := findKinds(fs, FindingPattern, "JWT"); len(p) != 1 {
		t.Errorf("JWT pattern: %+v", p)
	}
}

func TestScanPatternInsideBase64(t *testing.T) {
	s := NewScanner(testSecrets(), testPatterns())
	view := []byte("Basic " + base64.StdEncoding.EncodeToString([]byte("aws:AKIAABCDEFGHIJKLMNOP")))
	p := findKinds(s.Scan(view), FindingPattern, "AWS")
	if len(p) != 1 || p[0].Encoding != EncBase64 || p[0].Match != "AKIAABCDEFGHIJKLMNOP" {
		t.Fatalf("pattern in base64: %+v", p)
	}
}

func TestScanDuplicateValueFirstName(t *testing.T) {
	s := NewScanner(testSecrets(), nil)
	fs := s.Scan([]byte("x=" + dupVal))
	if len(fs) != 1 || fs[0].Name != "DUP_A" {
		t.Fatalf("duplicate value findings = %+v, want single DUP_A", fs)
	}
}

func TestScanNamedSecretBeatsPattern(t *testing.T) {
	secrets := []Secret{{Name: "AWS_KEY", Value: "AKIAABCDEFGHIJKLMNOP", Placeholder: "OC_SECRET_AWS_KEY"}}
	s := NewScanner(secrets, testPatterns())
	fs := s.Scan([]byte("id=AKIAABCDEFGHIJKLMNOP"))
	if len(fs) != 1 || fs[0].Kind != FindingValue || fs[0].Name != "AWS_KEY" {
		t.Fatalf("findings = %+v, want only the named secret", fs)
	}
}

func TestScanBase64AlignmentAtViewStart(t *testing.T) {
	s := NewScanner(testSecrets(), nil)
	full := base64.StdEncoding.EncodeToString([]byte("some padding text before the secret " + stripeVal + " and after"))
	// Cut the run at an odd offset, as a streaming window would.
	for skip := 1; skip <= 3; skip++ {
		fs := s.Scan([]byte(full[skip:]))
		if len(findKinds(fs, FindingValue, "STRIPE_SECRET_KEY")) != 1 {
			t.Errorf("skip %d: value not found in misaligned run", skip)
		}
	}
}

func TestScanNoFalsePositives(t *testing.T) {
	s := NewScanner(testSecrets(), testPatterns())
	views := [][]byte{
		[]byte("GET /v1/charges?limit=10 HTTP/1.1"),
		[]byte(`{"model":"claude","messages":[{"role":"user","content":"hello world, no secrets here"}]}`),
		[]byte("Bearer " + base64.StdEncoding.EncodeToString([]byte("nothing to see here at all"))),
	}
	if fs := s.Scan(views...); len(fs) != 0 {
		t.Fatalf("unexpected findings: %+v", fs)
	}
}

func TestRewriteViewBase64(t *testing.T) {
	s := NewScanner(testSecrets(), nil)
	orig := "Basic " + base64.StdEncoding.EncodeToString([]byte("git:OC_SECRET_STRIPE_SECRET_KEY"))
	fs := s.Scan([]byte(orig))
	if len(fs) != 1 || fs[0].Encoding != EncBase64 {
		t.Fatalf("findings = %+v", fs)
	}
	out := rewriteView([]byte(orig), []edit{{f: fs[0], to: stripeVal}})
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("git:"+stripeVal))
	if string(out) != want {
		t.Fatalf("rewrite = %q, want %q", out, want)
	}
}

func TestHostMatches(t *testing.T) {
	cases := []struct {
		pat, host string
		want      bool
	}{
		{"api.stripe.example", "api.stripe.example", true},
		{"api.stripe.example", "API.Stripe.Example", true},
		{"api.stripe.example", "evil.example", false},
		{"*.stripe.example", "api.stripe.example", true},
		{"*.stripe.example", "a.b.stripe.example", false},
		{"*.stripe.example", "stripe.example", false},
		{"*.stripe.example", "xstripe.example", false},
	}
	for _, c := range cases {
		if got := hostMatches([]string{c.pat}, c.host); got != c.want {
			t.Errorf("hostMatches(%q, %q) = %v, want %v", c.pat, c.host, got, c.want)
		}
	}
}
