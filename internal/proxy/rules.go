package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/jaxsonoles/openclose/internal/audit"
)

// Reasons written to audit rows.
const (
	ReasonSecretToUnboundHost      = "secret-to-unbound-host"
	ReasonPlaceholderToUnboundHost = "placeholder-to-unbound-host"
	ReasonBodySubstitutionDisabled = "body-substitution-disabled"
	ReasonBodyTooLargeForSubst     = "body-too-large-for-substitution"
	ReasonBodyTooLargeForScrub     = "body-too-large-for-scrub"
	ReasonPatternToUnboundHost     = "pattern-to-unbound-host:" // + name
	ReasonPrivateAddress           = "private-address"
	ReasonPlainHTTP                = "secret-over-plain-http"
	ReasonUnsupportedEncoding      = "unsupported-encoding"
	ReasonUpstreamError            = "upstream-error"
)

// location says where a finding sits in the request.
type location int

const (
	locHeader location = iota
	locPath
	locQuery
	locBody
)

// ruleset is the per-request policy engine. It is pure: no network, no I/O.
type ruleset struct {
	secrets  []Secret
	patterns []Pattern
	cliHosts []string
	scanner  *Scanner
}

func newRuleset(secrets []Secret, patterns []Pattern, cliHosts []string) *ruleset {
	hosts := make([]string, len(cliHosts))
	for i, h := range cliHosts {
		hosts[i] = strings.ToLower(h)
	}
	return &ruleset{secrets: secrets, patterns: patterns, cliHosts: hosts,
		scanner: NewScanner(secrets, patterns)}
}

// verdict is the result of screening a request.
type verdict struct {
	Outcome      audit.Outcome
	Reason       string // refusal reason, or ";"-joined notes when allowed
	Status       int    // 403 when refused, else 0
	Body         string // 403 body text
	Placeholders []string
	Substituted  []string
}

func (v *verdict) refused() bool { return v.Status == http.StatusForbidden }

func (v *verdict) note(n string) {
	for _, e := range strings.Split(v.Reason, ";") {
		if e == n {
			return
		}
	}
	if v.Reason == "" {
		v.Reason = n
	} else {
		v.Reason += ";" + n
	}
}

func (v *verdict) placeholder(p string) { v.Placeholders = appendUnique(v.Placeholders, p) }

func (v *verdict) raise(o audit.Outcome) {
	if rank(o) > rank(v.Outcome) {
		v.Outcome = o
	}
}

func rank(o audit.Outcome) int {
	switch o {
	case audit.Refused:
		return 3
	case audit.Scrubbed:
		return 2
	case audit.Substituted:
		return 1
	default:
		return 0
	}
}

func appendUnique(list []string, s string) []string {
	for _, e := range list {
		if e == s {
			return list
		}
	}
	return append(list, s)
}

// refusalBody is the 403 text: names the placeholder, never the value,
// and suggests no command.
func refusalBody(token, host string) string {
	return fmt.Sprintf("openclose: refused: %s may not be sent to %s\n", token, host)
}

// plainHTTPSuffix marks a host reached without TLS (see Proxy.screenHost). No
// binding matches the marked name, so no secret can go there.
const plainHTTPSuffix = " (plain http)"

// refuseUnbound refuses token toward host, which is not in bound. It says so
// when the missing TLS is the only thing wrong.
func refuseUnbound(reason, token string, bound []string, host string) action {
	if h, plain := strings.CutSuffix(host, plainHTTPSuffix); plain && hostMatches(bound, h) {
		reason = ReasonPlainHTTP
	}
	return action{kind: actRefuse, reason: reason, body: refusalBody(token, host)}
}

// actKind is what to do about one finding.
type actKind int

const (
	actAllow actKind = iota
	actScrub
	actSubstitute
	actRefuse
)

type action struct {
	kind        actKind
	replacement string // scrub: placeholder; substitute: real value (unencoded)
	reason      string
	body        string
}

// decide applies the design-doc rules to one finding. streaming means the
// body is above the cap and cannot be rewritten.
func (r *ruleset) decide(v *verdict, f Finding, host string, loc location, streaming bool) action {
	switch f.Kind {
	case FindingValue:
		s := f.Secret
		switch {
		case hostMatches(r.cliHosts, host):
			if streaming {
				return action{kind: actRefuse, reason: ReasonBodyTooLargeForScrub, body: refusalBody(s.Placeholder, host)}
			}
			v.placeholder(s.Placeholder)
			return action{kind: actScrub, replacement: s.Placeholder}
		case hostMatches(s.Hosts, host):
			v.placeholder(s.Placeholder + "(raw)")
			return action{kind: actAllow}
		default:
			return refuseUnbound(ReasonSecretToUnboundHost, s.Placeholder, s.Hosts, host)
		}

	case FindingPlaceholder:
		if f.Secret == nil {
			v.placeholder(f.Name) // unknown token: harmless, record it
			return action{kind: actAllow}
		}
		s := f.Secret
		v.placeholder(s.Placeholder)
		switch {
		case hostMatches(s.Hosts, host):
			if loc == locBody {
				if !s.Body {
					return action{kind: actRefuse, reason: ReasonBodySubstitutionDisabled, body: refusalBody(s.Placeholder, host)}
				}
				if streaming {
					v.note(ReasonBodyTooLargeForSubst)
					return action{kind: actAllow}
				}
			}
			v.Substituted = appendUnique(v.Substituted, s.Name)
			return action{kind: actSubstitute, replacement: s.Value}
		case hostMatches(r.cliHosts, host):
			return action{kind: actAllow}
		default:
			return refuseUnbound(ReasonPlaceholderToUnboundHost, s.Placeholder, s.Hosts, host)
		}

	case FindingPattern:
		p := f.Pattern
		token := "OC_PATTERN_" + p.Name
		switch {
		case p.LogOnly:
			v.note("pattern:" + p.Name)
			return action{kind: actAllow}
		case len(p.Hosts) > 0 && hostMatches(p.Hosts, host):
			v.note("pattern:" + p.Name)
			return action{kind: actAllow}
		case hostMatches(r.cliHosts, host):
			if streaming {
				return action{kind: actRefuse, reason: ReasonBodyTooLargeForScrub, body: refusalBody(token, host)}
			}
			v.placeholder(token)
			return action{kind: actScrub, replacement: token}
		default:
			return refuseUnbound(ReasonPatternToUnboundHost+p.Name, token, p.Hosts, host)
		}
	}
	return action{kind: actAllow}
}

// view is one scannable piece of the request.
type view struct {
	loc   location
	key   string // header name
	index int    // header value index
	data  []byte
}

// screenRequest is the single entry point for the secret rules: it scans
// the headers, URL and (buffered) body of req toward host, decides per
// finding, rewrites req in place (scrub / substitute) and returns the
// verdict. If the verdict is refused, req is left untouched.
//
// body is the decoded request body (nil when there is none or when it is
// streamed above the cap; streamed bodies go through screenChunk). The
// returned body is the rewritten body, or body itself when unchanged.
func (r *ruleset) screenRequest(req *http.Request, host string, body []byte) (verdict, []byte) {
	v := verdict{Outcome: audit.Allowed}
	views := r.requestViews(req, body)
	raw := make([][]byte, len(views))
	for i := range views {
		raw[i] = views[i].data
	}
	findings := r.scanner.Scan(raw...)

	edits := make([][]edit, len(views))
	for _, f := range findings {
		vw := views[f.View]
		act := r.decide(&v, f, host, vw.loc, false)
		switch act.kind {
		case actRefuse:
			return verdict{Outcome: audit.Refused, Reason: act.reason, Status: http.StatusForbidden,
				Body: act.body, Placeholders: v.Placeholders}, body
		case actScrub:
			v.raise(audit.Scrubbed)
			edits[f.View] = append(edits[f.View], edit{f: f, to: act.replacement})
		case actSubstitute:
			v.raise(audit.Substituted)
			edits[f.View] = append(edits[f.View], edit{f: f, to: encodeFor(act.replacement, vw.loc, f.Encoding, req)})
		}
	}

	newBody := body
	changedURL := false
	for i, vw := range views {
		if len(edits[i]) == 0 {
			continue
		}
		out := rewriteView(vw.data, edits[i])
		switch vw.loc {
		case locHeader:
			req.Header[vw.key][vw.index] = string(out)
		case locPath:
			req.URL.RawPath = string(out)
			if p, err := url.PathUnescape(string(out)); err == nil {
				req.URL.Path = p
			}
			changedURL = true
		case locQuery:
			req.URL.RawQuery = string(out)
			changedURL = true
		case locBody:
			newBody = out
		}
	}
	if changedURL {
		req.RequestURI = req.URL.RequestURI()
	}
	return v, newBody
}

// requestViews lists the scannable parts of req: every header value
// (except Host), the escaped path, the raw query, and the body.
func (r *ruleset) requestViews(req *http.Request, body []byte) []view {
	var views []view
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for i, val := range req.Header[k] {
			views = append(views, view{loc: locHeader, key: k, index: i, data: []byte(val)})
		}
	}
	if req.URL != nil {
		views = append(views, view{loc: locPath, data: []byte(req.URL.EscapedPath())})
		views = append(views, view{loc: locQuery, data: []byte(req.URL.RawQuery)})
	}
	if body != nil {
		views = append(views, view{loc: locBody, data: body})
	}
	return views
}

// encodeFor encodes a real value for the place it is being substituted
// into. Values dropped into a base64 run are encoded by rewriteView.
func encodeFor(value string, loc location, enc string, req *http.Request) string {
	if enc == EncBase64 {
		return value
	}
	switch loc {
	case locQuery:
		return url.QueryEscape(value)
	case locPath:
		return url.PathEscape(value)
	case locBody:
		if ct := req.Header.Get("Content-Type"); strings.Contains(strings.ToLower(ct), "json") {
			return jsonEscape(value)
		}
	}
	return value
}

func jsonEscape(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	t := strings.TrimSuffix(buf.String(), "\n")
	return t[1 : len(t)-1]
}

// edit is one replacement inside a view.
type edit struct {
	f  Finding
	to string
}

// rewriteView applies edits to data. Textual spans are replaced directly;
// base64 runs are decoded, rewritten in plaintext and re-encoded the way
// they were encoded. Overlapping textual edits keep the first.
func rewriteView(data []byte, edits []edit) []byte {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].f.Start < edits[j].f.Start })
	var out bytes.Buffer
	pos := 0
	for i := 0; i < len(edits); {
		e := edits[i]
		if e.f.Start < pos {
			i++
			continue
		}
		out.Write(data[pos:e.f.Start])
		if e.f.Encoding == EncBase64 {
			// Collect every edit on this run.
			j := i
			var group []edit
			for j < len(edits) && edits[j].f.Start == e.f.Start && edits[j].f.End == e.f.End {
				group = append(group, edits[j])
				j++
			}
			run := data[e.f.Start:e.f.End]
			if plain, ok := decodeBase64Loose(run); ok {
				for _, g := range group {
					plain = bytes.ReplaceAll(plain, []byte(g.f.Match), []byte(g.to))
				}
				out.Write(encodeBase64Like(run, plain))
			} else {
				out.Write(run)
			}
			pos = e.f.End
			i = j
			continue
		}
		out.WriteString(e.to)
		pos = e.f.End
		i++
	}
	out.Write(data[pos:])
	return out.Bytes()
}

// hostMatches reports whether host equals one of patterns, or matches a
// "*.apex" wildcard by exactly one label.
func hostMatches(patterns []string, host string) bool {
	host = strings.ToLower(host)
	for _, p := range patterns {
		p = strings.ToLower(p)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			apex := p[2:]
			if !strings.HasSuffix(host, "."+apex) {
				continue
			}
			label := host[:len(host)-len(apex)-1]
			if label != "" && !strings.Contains(label, ".") {
				return true
			}
			continue
		}
		if p == host {
			return true
		}
	}
	return false
}

// redact replaces every real secret value in s with its placeholder so
// error text can be logged safely.
func (r *ruleset) redact(s string) string {
	for _, sec := range r.secrets {
		if len(sec.Value) >= minValueLen {
			s = strings.ReplaceAll(s, sec.Value, sec.Placeholder)
		}
	}
	return s
}
