package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jaxsonoles/openclose/internal/secrets"
)

// ErrInSandbox is returned by every mutating call when OC_SANDBOX=1 is set:
// an agent inside a session must not be able to widen its own policy.
var ErrInSandbox = errors.New("policy: refusing to change policy from inside an openclose session (OC_SANDBOX=1)")

// ErrMalformed wraps every parse error; the message carries the line number.
var ErrMalformed = errors.New("policy: malformed line")

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Bind is one `bind NAME host [--body]` line.
type Bind struct {
	Name string
	Host string
	Body bool
}

// Line renders the directive in file form.
func (b Bind) Line() string {
	s := "bind " + b.Name + " " + b.Host
	if b.Body {
		s += " --body"
	}
	return s
}

// Policy is the parsed content of the policy file, in file order.
type Policy struct {
	// Binds are the extra secret → host bindings.
	Binds []Bind
	// Allows are egress hosts added to the CLI allowlist.
	Allows []string
	// AllowHTTP are hosts that may get their secrets over plain http.
	AllowHTTP []string
	// AllowReads are absolute paths removed from the deny-read set.
	AllowReads []string
}

// Load reads the policy at path. A missing file is an empty policy, not an
// error. A malformed line fails with ErrMalformed and its line number;
// hosts are validated exactly as the append commands validate them, so a
// hand-edited `bind X *.amazonaws.com` is refused at load, not silently
// honoured.
func Load(path string) (Policy, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{}, nil
	}
	if err != nil {
		return Policy{}, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads policy lines from r. See Load for the rules.
func Parse(r io.Reader) (Policy, error) {
	var p Policy
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		bad := func(msg string) error {
			return fmt.Errorf("%w %d: %s: %q", ErrMalformed, n, msg, line)
		}
		switch fields[0] {
		case "bind":
			if len(fields) < 3 || len(fields) > 4 {
				return Policy{}, bad("want `bind NAME host [--body]`")
			}
			b := Bind{Name: fields[1], Host: fields[2]}
			if len(fields) == 4 {
				if fields[3] != "--body" {
					return Policy{}, bad("unknown flag " + fields[3])
				}
				b.Body = true
			}
			if err := validateBind(b); err != nil {
				return Policy{}, bad(err.Error())
			}
			p.Binds = append(p.Binds, b)
		case "allow":
			if len(fields) != 2 {
				return Policy{}, bad("want `allow host`")
			}
			if err := secrets.ValidateHost(fields[1]); err != nil {
				return Policy{}, bad(err.Error())
			}
			p.Allows = append(p.Allows, fields[1])
		case "allow-http":
			if len(fields) != 2 {
				return Policy{}, bad("want `allow-http host`")
			}
			if err := secrets.ValidateBinding(fields[1]); err != nil {
				return Policy{}, bad(err.Error())
			}
			p.AllowHTTP = append(p.AllowHTTP, fields[1])
		case "allow-read":
			if len(fields) != 2 {
				return Policy{}, bad("want `allow-read /abs/path`")
			}
			if err := validatePath(fields[1]); err != nil {
				return Policy{}, bad(err.Error())
			}
			p.AllowReads = append(p.AllowReads, fields[1])
		default:
			return Policy{}, bad("unknown directive " + fields[0])
		}
	}
	if err := sc.Err(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func validateBind(b Bind) error {
	if !envNameRe.MatchString(b.Name) {
		return fmt.Errorf("%q is not a valid variable name", b.Name)
	}
	if secrets.Builtins().NeverBind(b.Name) {
		return fmt.Errorf("%s: %w: AWS credentials sign requests (SigV4) and are never sent verbatim", b.Name, secrets.ErrNeverBindable)
	}
	return secrets.ValidateBinding(b.Host)
}

func validatePath(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%q is not an absolute path", p)
	}
	if filepath.Clean(p) != p {
		return fmt.Errorf("%q is not a clean path (use %s)", p, filepath.Clean(p))
	}
	return nil
}

// AppendBind appends `bind name host [--body]` to the policy at path.
// It refuses under OC_SANDBOX=1, validates host with
// secrets.ValidateBinding, refuses AWS credential names, and is a no-op
// when the identical line is already present.
func AppendBind(path, name, host string, body bool) error {
	b := Bind{Name: name, Host: host, Body: body}
	if err := validateBind(b); err != nil {
		return fmt.Errorf("bind %s: %w", name, err)
	}
	return appendLine(path, b.Line(), func(p Policy) bool {
		for _, x := range p.Binds {
			if x == b {
				return true
			}
		}
		return false
	})
}

// AppendAllow appends `allow host`. Same refusal and idempotency rules as
// AppendBind; the host is validated with secrets.ValidateHost.
func AppendAllow(path, host string) error {
	if err := secrets.ValidateHost(host); err != nil {
		return fmt.Errorf("allow: %w", err)
	}
	return appendLine(path, "allow "+host, func(p Policy) bool {
		return contains(p.Allows, host)
	})
}

// AppendAllowHTTP appends `allow-http host`. Same refusal and idempotency
// rules as AppendBind; the host is validated like a binding.
func AppendAllowHTTP(path, host string) error {
	if err := secrets.ValidateBinding(host); err != nil {
		return fmt.Errorf("allow-http: %w", err)
	}
	return appendLine(path, "allow-http "+host, func(p Policy) bool {
		return contains(p.AllowHTTP, host)
	})
}

// AppendAllowRead appends `allow-read /abs/path`. The path must be
// absolute and clean. Same refusal and idempotency rules as AppendBind.
func AppendAllowRead(path, p string) error {
	if err := validatePath(p); err != nil {
		return fmt.Errorf("allow-read: %w", err)
	}
	return appendLine(path, "allow-read "+p, func(pol Policy) bool {
		return contains(pol.AllowReads, p)
	})
}

// appendLine is the shared mutator. Order matters: the sandbox check is
// first so nothing inside a session can even validate its way to a write;
// then the existing file must parse (never append to a broken file); then
// idempotency; then create dir 0700 / file 0600 and append one line.
func appendLine(path, line string, present func(Policy) bool) error {
	if os.Getenv(secrets.SandboxEnv) == "1" {
		return ErrInSandbox
	}
	existing, err := Load(path)
	if err != nil {
		return err
	}
	if present(existing) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	prefix := ""
	if st, err := os.Stat(path); err == nil && st.Size() > 0 {
		// Keep the file well-formed if the last line lacks a newline.
		last, err := lastByte(path)
		if err != nil {
			return err
		}
		if last != '\n' {
			prefix = "\n"
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString(prefix + line + "\n"); err != nil {
		return err
	}
	return f.Close()
}

func lastByte(path string) (byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, 1)
	if _, err := f.Seek(-1, io.SeekEnd); err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(f, buf); err != nil {
		return 0, err
	}
	return buf[0], nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
