// Package probe verifies that the agent CLI's sandbox is actually enforcing
// the session settings before openclose reveals anything. Results are cached
// by a hash of (CLI binary, CLI version, bwrap version, session settings,
// deny sets) so the cached path adds no launch latency.
package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"sort"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
)

// keyInput is the canonical serialisation hashed by Key. Field order is
// fixed by the struct; slices are sorted copies.
type keyInput struct {
	Name         string   `json:"name"`
	Binary       string   `json:"binary"`
	BinaryPath   string   `json:"binaryPath"`
	BinarySize   int64    `json:"binarySize"`
	BinaryMTime  int64    `json:"binaryMTime"`
	CLIVersion   string   `json:"cliVersion"`
	BwrapVersion string   `json:"bwrapVersion"`
	Settings     string   `json:"settings"`
	DenyRead     []string `json:"denyRead"`
	DenyWrite    []string `json:"denyWrite"`
	// ProxyLogin separates passes earned since the canary demands a login
	// from older ones, which did not show that the CLI can send it.
	ProxyLogin bool `json:"proxyLogin"`
}

// Key returns the probe cache key: hex SHA-256 over the CLI name and
// binary (resolved path, size, mtime), the CLI and bwrap versions, the
// session settings bytes and both deny sets. Any change in any input
// changes the key, so a cached pass never outlives the configuration it
// was earned under.
func Key(cli *adapter.CLI, cliVersion, bwrapVersion string, sessionSettings []byte, denyRead, denyWrite []string) string {
	in := keyInput{
		Name:         cli.Name,
		Binary:       cli.Binary,
		CLIVersion:   cliVersion,
		BwrapVersion: bwrapVersion,
		Settings:     hexSum(sessionSettings),
		DenyRead:     sortedCopy(denyRead),
		DenyWrite:    sortedCopy(denyWrite),
		ProxyLogin:   true,
	}
	if p, err := exec.LookPath(cli.Binary); err == nil {
		in.BinaryPath = p
		if st, err := os.Stat(p); err == nil {
			in.BinarySize = st.Size()
			in.BinaryMTime = st.ModTime().UnixNano()
		}
	}
	b, _ := json.Marshal(in)
	return hexSum(b)
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// BwrapVersion returns the installed bubblewrap version ("0.11.1") or an
// error when bwrap is not on PATH.
func BwrapVersion() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bwrap", "--version").Output()
	if err != nil {
		return "", err
	}
	_, _, _, ok := adapter.ParseVersion(string(out))
	if !ok {
		return "", &exec.Error{Name: "bwrap", Err: os.ErrInvalid}
	}
	return string(versionBytes(out)), nil
}

// versionBytes extracts the dotted version from "bubblewrap 0.11.1\n".
func versionBytes(out []byte) []byte {
	start, end := -1, len(out)
	for i, c := range out {
		isV := c >= '0' && c <= '9' || c == '.'
		if start < 0 && isV {
			start = i
		} else if start >= 0 && !isV {
			end = i
			break
		}
	}
	if start < 0 {
		return nil
	}
	return out[start:end]
}
