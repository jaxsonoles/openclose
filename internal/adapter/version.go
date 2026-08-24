package adapter

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// versionRe finds the first dotted version in a CLI's --version output,
// e.g. "2.1.241 (Claude Code)" → "2.1.241".
var versionRe = regexp.MustCompile(`\d+\.\d+(?:\.\d+)?`)

// runVersion runs binary with args (bounded to 10 s) and returns the first
// dotted version number in its output.
func runVersion(ctx context.Context, binary string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w (%s)", binary, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	v := versionRe.FindString(string(out))
	if v == "" {
		return "", fmt.Errorf("%s %s: no version in %q", binary, strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return v, nil
}

// ParseVersion splits "MAJOR.MINOR[.PATCH]" (optionally with a leading
// "v" or trailing text) into numbers. Missing parts are zero.
func ParseVersion(v string) (major, minor, patch int, ok bool) {
	m := versionRe.FindString(v)
	if m == "" {
		return 0, 0, 0, false
	}
	parts := strings.Split(m, ".")
	nums := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0, 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], true
}

// VersionAtLeast reports whether v is >= the given MAJOR.MINOR.PATCH.
func VersionAtLeast(v string, major, minor, patch int) bool {
	a, b, c, ok := ParseVersion(v)
	if !ok {
		return false
	}
	if a != major {
		return a > major
	}
	if b != minor {
		return b > minor
	}
	return c >= patch
}
