package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// FindingKind classifies what Scan found.
type FindingKind int

const (
	// FindingValue: a real secret value (in some encoding).
	FindingValue FindingKind = iota + 1
	// FindingPlaceholder: an OC_SECRET_<NAME> token.
	FindingPlaceholder
	// FindingPattern: a Pattern regexp match not covered by a secret value.
	FindingPattern
)

// Encodings a finding may be reported in.
const (
	EncRaw    = "raw"
	EncJSON   = "json"   // JSON string escaping (\" \/ \\ \u00XX)
	EncURL    = "url"    // percent-encoding
	EncBase64 = "base64" // inside a base64 run (standard or URL alphabet)
)

// Finding is one detection inside a scanned view.
type Finding struct {
	Kind FindingKind
	// Name is the secret name, the pattern name, or — for placeholders
	// that match no known secret — the placeholder token itself.
	Name     string
	Secret   *Secret  // set for FindingValue and known placeholders
	Pattern  *Pattern // set for FindingPattern
	Encoding string
	View     int // index into the views passed to Scan
	// Start and End delimit the encoded span in the view. For EncBase64
	// that is the whole base64 run containing the match.
	Start, End int
	// Match is the matched text as it appears in the decoded form (for
	// EncRaw it equals view[Start:End]). Never a placeholder for values.
	Match string
}

// Scanner is the pure detection logic shared by the proxy and doctor.
type Scanner struct {
	secrets  []Secret
	patterns []Pattern
	forms    []valueForm
	byToken  map[string]int // placeholder token -> secret index (first wins)
	maxLen   int            // longest secret value in bytes
}

type valueForm struct {
	idx  int
	enc  string
	text []byte
}

var placeholderRe = regexp.MustCompile(`OC_SECRET_[A-Za-z0-9_]+`)

// minBase64Run is the shortest run of base64 alphabet bytes worth decoding.
const minBase64Run = 16

func isBase64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '+' || c == '/' || c == '_' || c == '-'
}

// base64Runs returns the [start, end) spans of every run of at least
// minBase64Run alphabet bytes, including up to two trailing '='. It is a
// linear byte scan: regexp is far too slow for multi-megabyte bodies.
func base64Runs(v []byte) [][2]int {
	var runs [][2]int
	start := -1
	for i := 0; i <= len(v); i++ {
		if i < len(v) && isBase64Byte(v[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= minBase64Run {
				end := i
				for pad := 0; pad < 2 && end < len(v) && v[end] == '='; pad++ {
					end++
				}
				runs = append(runs, [2]int{start, end})
			}
			start = -1
		}
	}
	return runs
}

// minValueLen guards against pathological table entries: values shorter
// than this are never searched for (they would match everywhere).
const minValueLen = 4

// NewScanner builds a Scanner over a secret table and pattern list. Two
// secrets with the same value resolve to the first one by table order.
func NewScanner(secrets []Secret, patterns []Pattern) *Scanner {
	s := &Scanner{secrets: secrets, patterns: patterns, byToken: map[string]int{}}
	seen := map[string]bool{}
	for i, sec := range secrets {
		if sec.Placeholder != "" {
			if _, dup := s.byToken[sec.Placeholder]; !dup {
				s.byToken[sec.Placeholder] = i
			}
		}
		if len(sec.Value) < minValueLen || seen[sec.Value] {
			continue
		}
		seen[sec.Value] = true
		if len(sec.Value) > s.maxLen {
			s.maxLen = len(sec.Value)
		}
		for _, f := range encodedForms(sec.Value) {
			s.forms = append(s.forms, valueForm{idx: i, enc: f.enc, text: []byte(f.text)})
		}
	}
	return s
}

// MaxValueLen is the byte length of the longest secret value; the streaming
// window is sized from it.
func (s *Scanner) MaxValueLen() int { return s.maxLen }

type encodedForm struct {
	enc  string
	text string
}

// encodedForms returns the distinct textual forms of a value that may
// appear in a request: raw, JSON-escaped variants and percent-encoded
// variants. The raw form is always first.
func encodedForms(v string) []encodedForm {
	out := []encodedForm{{EncRaw, v}}
	add := func(enc, text string) {
		for _, e := range out {
			if e.text == text {
				return
			}
		}
		out = append(out, encodedForm{enc, text})
	}
	// JSON: encoding/json with and without HTML escaping, plus the \/ form.
	if b, err := json.Marshal(v); err == nil {
		add(EncJSON, string(b[1:len(b)-1]))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err == nil {
		t := strings.TrimSuffix(buf.String(), "\n")
		t = t[1 : len(t)-1]
		add(EncJSON, t)
		add(EncJSON, strings.ReplaceAll(t, "/", `\/`))
	}
	// URL: query and path escaping, upper- and lower-case hex.
	q := url.QueryEscape(v)
	add(EncURL, q)
	add(EncURL, lowerHex(q))
	p := url.PathEscape(v)
	add(EncURL, p)
	add(EncURL, lowerHex(p))
	return out
}

// lowerHex lower-cases the hex digits of percent escapes.
func lowerHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1] = lowerASCII(b[i+1])
			b[i+2] = lowerASCII(b[i+2])
		}
	}
	return string(b)
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// Scan searches each view for real secret values (raw, JSON-escaped,
// percent-encoded, and inside base64 runs), placeholders and pattern hits.
// Findings are returned in view order, then by Start.
func (s *Scanner) Scan(views ...[]byte) []Finding {
	var out []Finding
	for vi, v := range views {
		out = append(out, s.scanView(v, vi, -1)...)
	}
	return out
}

// scanView scans one view. leadSkip is the known alignment of a base64
// run that begins at offset 0 (a run cut by a streaming window): the
// number of leading bytes to drop before decoding. -1 means unknown, in
// which case all four alignments are tried.
func (s *Scanner) scanView(v []byte, vi int, leadSkip int) []Finding {
	if len(v) == 0 {
		return nil
	}
	fs := s.scanRaw(v, vi)
	fs = append(fs, s.scanBase64(v, vi, leadSkip)...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Start < fs[j].Start })
	return fs
}

type span struct{ start, end int }

func overlaps(a span, spans []span) bool {
	for _, b := range spans {
		if a.start < b.end && b.start < a.end {
			return true
		}
	}
	return false
}

// scanRaw finds textual forms of values, placeholders and patterns in v.
func (s *Scanner) scanRaw(v []byte, vi int) []Finding {
	var fs []Finding
	var valueSpans []span
	for _, f := range s.forms {
		for _, at := range indexAll(v, f.text) {
			sp := span{at, at + len(f.text)}
			if overlaps(sp, valueSpans) {
				continue // a longer/earlier form already covers it
			}
			valueSpans = append(valueSpans, sp)
			sec := &s.secrets[f.idx]
			fs = append(fs, Finding{Kind: FindingValue, Name: sec.Name, Secret: sec,
				Encoding: f.enc, View: vi, Start: sp.start, End: sp.end, Match: string(f.text)})
		}
	}
	fs = append(fs, s.findPlaceholders(v, vi, EncRaw, 0, 0, nil)...)
	fs = append(fs, s.findPatterns(v, vi, EncRaw, 0, 0, nil, valueSpans)...)
	return fs
}

// scanBase64 decodes every base64-looking run and searches the plaintext.
// A run at the start of the view may have been cut by a streaming window:
// it is decoded at the alignment leadSkip if known, else at all four.
func (s *Scanner) scanBase64(v []byte, vi int, leadSkip int) []Finding {
	var fs []Finding
	for _, loc := range base64Runs(v) {
		run := v[loc[0]:loc[1]]
		first, aligns := 0, 1
		if loc[0] == 0 {
			if leadSkip >= 0 {
				first = leadSkip % 4
			} else {
				aligns = 4
			}
		}
		for skip := first; skip < first+aligns && skip < len(run); skip++ {
			dec, ok := decodeBase64Loose(run[skip:])
			if !ok || len(dec) == 0 {
				continue
			}
			found := s.scanDecoded(dec, vi, loc[0], loc[1])
			if len(found) > 0 {
				fs = append(fs, found...)
				break
			}
		}
	}
	return fs
}

// scanDecoded searches a base64 plaintext for raw values, placeholders and
// patterns; findings carry the run's span.
func (s *Scanner) scanDecoded(dec []byte, vi, start, end int) []Finding {
	var fs []Finding
	var valueSpans []span
	seen := map[string]bool{}
	for _, f := range s.forms {
		if f.enc != EncRaw {
			continue
		}
		for _, at := range indexAll(dec, f.text) {
			sp := span{at, at + len(f.text)}
			valueSpans = append(valueSpans, sp)
			if seen[string(f.text)] {
				continue
			}
			seen[string(f.text)] = true
			sec := &s.secrets[f.idx]
			fs = append(fs, Finding{Kind: FindingValue, Name: sec.Name, Secret: sec,
				Encoding: EncBase64, View: vi, Start: start, End: end, Match: string(f.text)})
		}
	}
	fs = append(fs, s.findPlaceholders(dec, vi, EncBase64, start, end, seen)...)
	fs = append(fs, s.findPatterns(dec, vi, EncBase64, start, end, seen, valueSpans)...)
	return fs
}

func (s *Scanner) findPlaceholders(v []byte, vi int, enc string, start, end int, seen map[string]bool) []Finding {
	var fs []Finding
	for _, loc := range placeholderRe.FindAllIndex(v, -1) {
		tok := string(v[loc[0]:loc[1]])
		if seen != nil {
			if seen["ph:"+tok] {
				continue
			}
			seen["ph:"+tok] = true
		}
		f := Finding{Kind: FindingPlaceholder, Name: tok, Encoding: enc, View: vi, Match: tok}
		if idx, ok := s.byToken[tok]; ok {
			f.Secret = &s.secrets[idx]
			f.Name = f.Secret.Name
		}
		if enc == EncBase64 {
			f.Start, f.End = start, end
		} else {
			f.Start, f.End = loc[0], loc[1]
		}
		fs = append(fs, f)
	}
	return fs
}

func (s *Scanner) findPatterns(v []byte, vi int, enc string, start, end int, seen map[string]bool, valueSpans []span) []Finding {
	var fs []Finding
	for pi := range s.patterns {
		p := &s.patterns[pi]
		if p.Regexp == nil {
			continue
		}
		for _, loc := range p.Regexp.FindAllIndex(v, -1) {
			if overlaps(span{loc[0], loc[1]}, valueSpans) {
				continue // named secret takes precedence
			}
			match := string(v[loc[0]:loc[1]])
			if seen != nil {
				key := "pat:" + p.Name + ":" + match
				if seen[key] {
					continue
				}
				seen[key] = true
			}
			f := Finding{Kind: FindingPattern, Name: p.Name, Pattern: p, Encoding: enc, View: vi, Match: match}
			if enc == EncBase64 {
				f.Start, f.End = start, end
			} else {
				f.Start, f.End = loc[0], loc[1]
			}
			fs = append(fs, f)
		}
	}
	return fs
}

func indexAll(hay, needle []byte) []int {
	var out []int
	off := 0
	for {
		i := bytes.Index(hay[off:], needle)
		if i < 0 {
			return out
		}
		out = append(out, off+i)
		off += i + len(needle)
	}
}

// base64Alphabet reports which alphabet a run uses: "std", "url" or "" if
// it mixes both.
func base64Alphabet(run []byte) string {
	std := bytes.ContainsAny(run, "+/")
	urlA := bytes.ContainsAny(run, "-_")
	switch {
	case std && urlA:
		return ""
	case urlA:
		return "url"
	default:
		return "std"
	}
}

// decodeBase64Loose decodes a run in either alphabet, tolerating missing
// padding and a dangling trailing character.
func decodeBase64Loose(run []byte) ([]byte, bool) {
	alpha := base64Alphabet(run)
	if alpha == "" {
		return nil, false
	}
	trimmed := bytes.TrimRight(run, "=")
	if len(trimmed)%4 == 1 {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) < 4 {
		return nil, false
	}
	enc := base64.RawStdEncoding
	if alpha == "url" {
		enc = base64.RawURLEncoding
	}
	out := make([]byte, enc.DecodedLen(len(trimmed)))
	n, err := enc.Decode(out, trimmed)
	if err != nil {
		return nil, false
	}
	return out[:n], true
}

// encodeBase64Like re-encodes plaintext the way the original run was
// encoded: same alphabet, padded iff the original was padded (or its
// length was a multiple of four, where the two agree).
func encodeBase64Like(original, plain []byte) []byte {
	alpha := base64Alphabet(original)
	padded := bytes.HasSuffix(original, []byte("=")) || len(original)%4 == 0
	var enc *base64.Encoding
	switch {
	case alpha == "url" && padded:
		enc = base64.URLEncoding
	case alpha == "url":
		enc = base64.RawURLEncoding
	case padded:
		enc = base64.StdEncoding
	default:
		enc = base64.RawStdEncoding
	}
	out := make([]byte, enc.EncodedLen(len(plain)))
	enc.Encode(out, plain)
	return out
}
