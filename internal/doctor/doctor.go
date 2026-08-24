package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/secrets"
)

// Level is how serious a failed check is.
type Level int

const (
	// Info: never blocks anything.
	Info Level = iota
	// Warn: run still works; the user should know.
	Warn
	// Fatal: run refuses to start.
	Fatal
)

func (l Level) String() string {
	switch l {
	case Warn:
		return "warn"
	case Fatal:
		return "FAIL"
	}
	return "info"
}

// Check is one result line.
type Check struct {
	Name   string
	OK     bool
	Level  Level // meaning when !OK
	Detail string
	Hint   string
}

// Report is the outcome of a doctor run.
type Report struct {
	Checks []Check
}

// Fatal reports whether any failed check is fatal.
func (r Report) Fatal() bool {
	for _, c := range r.Checks {
		if !c.OK && c.Level == Fatal {
			return true
		}
	}
	return false
}

func (r *Report) add(c Check) { r.Checks = append(r.Checks, c) }

// MinBwrap is the minimum bubblewrap version Claude Code's sandbox needs.
var MinBwrap = [3]int{0, 9, 0}

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

// ParseVersion extracts the first x.y.z triple from s.
func ParseVersion(s string) ([3]int, bool) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range 3 {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func atLeast(v, min [3]int) bool {
	for i := range 3 {
		if v[i] != min[i] {
			return v[i] > min[i]
		}
	}
	return true
}

// Environment runs the host checks that need no CLI adapter: bwrap,
// user namespaces, socat, the CA files, and the state directories.
func Environment(ctx context.Context) Report {
	var r Report
	r.add(checkBwrap(ctx))
	r.add(checkUserNS())
	r.add(checkAppArmorUserNS())
	r.add(checkSocat())
	r.add(checkCA())
	r.add(checkDirs())
	return r
}

func checkBwrap(ctx context.Context) Check {
	c := Check{Name: "bwrap", Level: Fatal}
	out, err := exec.CommandContext(ctx, "bwrap", "--version").CombinedOutput()
	if err != nil {
		c.Detail = "not found"
		c.Hint = "install bubblewrap (apt install bubblewrap); the CLI sandbox needs it"
		return c
	}
	v, ok := ParseVersion(string(out))
	if !ok {
		c.Detail = strings.TrimSpace(string(out))
		c.Hint = "could not parse bwrap --version"
		return c
	}
	c.Detail = fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
	if !atLeast(v, MinBwrap) {
		c.Hint = fmt.Sprintf("need >= %d.%d.%d", MinBwrap[0], MinBwrap[1], MinBwrap[2])
		return c
	}
	c.OK = true
	return c
}

func checkUserNS() Check {
	c := Check{Name: "user namespaces", Level: Fatal, OK: true}
	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if strings.TrimSpace(string(b)) == "0" {
			c.OK = false
			c.Detail = "kernel.unprivileged_userns_clone=0"
			c.Hint = "sysctl -w kernel.unprivileged_userns_clone=1"
			return c
		}
	}
	if b, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if strings.TrimSpace(string(b)) == "0" {
			c.OK = false
			c.Detail = "user.max_user_namespaces=0"
			c.Hint = "sysctl -w user.max_user_namespaces=15000"
			return c
		}
	}
	c.Detail = "permitted"
	return c
}

// AppArmorRestrictsUserNS reports whether Ubuntu's AppArmor restriction on
// unprivileged user namespaces is on. When it is, Claude Code's seccomp
// helper (which nests a user namespace) fails and every sandboxed command
// produces no output unless sandbox.network.allowAllUnixSockets is true.
func AppArmorRestrictsUserNS() bool {
	b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func checkAppArmorUserNS() Check {
	c := Check{Name: "apparmor userns restriction", Level: Info, OK: true}
	if AppArmorRestrictsUserNS() {
		c.OK = false
		c.Detail = "kernel.apparmor_restrict_unprivileged_userns=1"
		c.Hint = "openclose sets sandbox.network.allowAllUnixSockets=true so Claude's seccomp helper is skipped; " +
			"sandboxed commands may then reach unix sockets (docker.sock etc.)"
		return c
	}
	c.Detail = "off"
	return c
}

// SocatPath returns the socat on PATH, or "" if none.
func SocatPath() string {
	p, err := exec.LookPath("socat")
	if err != nil {
		return ""
	}
	return p
}

func checkSocat() Check {
	c := Check{Name: "socat", Level: Info, OK: true}
	if p := SocatPath(); p != "" {
		c.Detail = p
		return c
	}
	c.OK = false
	c.Detail = "not installed"
	c.Hint = "openclose run puts its own minimal socat shim on PATH for the session (Claude's sandbox needs one); " +
		"apt install socat to use the real thing"
	return c
}

func checkCA() Check {
	c := Check{Name: "proxy CA", Level: Info, OK: true}
	_, keyErr := os.Stat(paths.CAKeyFile())
	_, certErr := os.Stat(paths.CACertFile())
	if keyErr != nil || certErr != nil {
		c.OK = false
		c.Detail = "not generated yet"
		c.Hint = "generated on the first openclose run / proxy"
		return c
	}
	if st, err := os.Stat(paths.CAKeyFile()); err == nil && st.Mode().Perm()&0o077 != 0 {
		c.OK = false
		c.Level = Warn
		c.Detail = fmt.Sprintf("%s is mode %o", paths.CAKeyFile(), st.Mode().Perm())
		c.Hint = "chmod 600 " + paths.CAKeyFile()
		return c
	}
	c.Detail = paths.CACertFile()
	return c
}

func checkDirs() Check {
	c := Check{Name: "state dirs", Level: Warn, OK: true}
	var bad []string
	for _, d := range []string{paths.StateDir(), paths.ConfigDir()} {
		st, err := os.Stat(d)
		if err != nil {
			continue // created on first run
		}
		if st.Mode().Perm()&0o077 != 0 {
			bad = append(bad, fmt.Sprintf("%s (%o)", d, st.Mode().Perm()))
		}
	}
	if len(bad) > 0 {
		c.OK = false
		c.Detail = strings.Join(bad, ", ")
		c.Hint = "chmod 700 these; they hold the CA key and audit log"
		return c
	}
	c.Detail = paths.StateDir()
	return c
}

// Repo runs the checks that depend on the repository: git-tracked .env
// files, nested .env files, and URL-with-userinfo values.
func Repo(ctx context.Context, root string) Report {
	var r Report
	files, err := secrets.EnvFiles(root)
	if err != nil {
		r.add(Check{Name: ".env discovery", Level: Fatal, Detail: err.Error()})
		return r
	}
	if len(files) == 0 {
		r.add(Check{Name: ".env files", OK: true, Level: Info, Detail: "none in repo root; sessions run as proxy + audit only"})
	} else {
		r.add(Check{Name: ".env files", OK: true, Level: Info, Detail: strings.Join(baseNames(files), ", ")})
	}
	r.add(checkTracked(ctx, root, files))
	r.add(checkNested(root))
	r.add(checkClassification(root))
	return r
}

func checkTracked(ctx context.Context, root string, files []string) Check {
	c := Check{Name: ".env not tracked by git", Level: Warn, OK: true}
	if len(files) == 0 {
		c.Detail = "n/a"
		return c
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		c.Detail = "not a git repo"
		return c
	}
	args := append([]string{"-C", root, "ls-files", "--error-unmatch", "--"}, files...)
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		// Some or all unmatched: the usual, good case. Find which are tracked.
		out, _ = exec.CommandContext(ctx, "git", append([]string{"-C", root, "ls-files", "--"}, files...)...).Output()
	}
	tracked := strings.Fields(string(out))
	if len(tracked) == 0 {
		c.Detail = "ok"
		return c
	}
	c.OK = false
	c.Detail = strings.Join(tracked, ", ")
	c.Hint = "git rm --cached these and add them to .gitignore"
	return c
}

func checkNested(root string) Check {
	c := Check{Name: "nested .env files", Level: Warn, OK: true}
	nested := secrets.NestedEnvFiles(root, 6)
	if len(nested) == 0 {
		c.Detail = "none"
		return c
	}
	rel := make([]string, 0, len(nested))
	for _, n := range nested {
		if r, err := filepath.Rel(root, n); err == nil {
			rel = append(rel, r)
		} else {
			rel = append(rel, n)
		}
	}
	c.OK = false
	c.Detail = strings.Join(rel, ", ")
	c.Hint = "v0.1 only protects .env files in the repo root; these stay readable"
	return c
}

func checkClassification(root string) Check {
	c := Check{Name: "secret classification", Level: Warn, OK: true}
	tbl, err := secrets.Load(root)
	if err != nil {
		c.OK = false
		c.Level = Fatal
		c.Detail = err.Error()
		return c
	}
	var warns []string
	for _, w := range tbl.Warnings() {
		warns = append(warns, fmt.Sprintf("[%s] %s: %s", w.Kind, w.Name, w.Message))
	}
	bound := 0
	for _, s := range tbl.Secrets() {
		if len(s.Hosts) > 0 {
			bound++
		}
	}
	c.Detail = fmt.Sprintf("%d secret(s), %d bound, %d clear", len(tbl.Secrets()), bound, len(tbl.ClearVars()))
	if len(warns) > 0 {
		c.OK = false
		c.Detail += "; " + strings.Join(warns, "; ")
	}
	return c
}

func baseNames(ps []string) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, filepath.Base(p))
	}
	return out
}

// Format renders a report for the terminal.
func Format(r Report) string {
	var b strings.Builder
	for _, c := range r.Checks {
		mark := "ok  "
		if !c.OK {
			mark = fmt.Sprintf("%-4s", c.Level)
		}
		fmt.Fprintf(&b, "%s %-28s %s\n", mark, c.Name, c.Detail)
		if !c.OK && c.Hint != "" {
			fmt.Fprintf(&b, "     -> %s\n", c.Hint)
		}
	}
	return b.String()
}
