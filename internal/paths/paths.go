// Package paths resolves openclose's on-disk locations.
//
// State (CA key, audit DB, probe cache) lives under the XDG data dir;
// policy lives under the XDG config dir. Both directories are on the
// sandbox deny-read set so the agent can never read them.
package paths

import (
	"os"
	"path/filepath"
)

const appName = "openclose"

// StateDir returns ~/.local/share/openclose (or $XDG_DATA_HOME/openclose).
// OPENCLOSE_STATE_DIR overrides everything; tests use it.
func StateDir() string {
	if v := os.Getenv("OPENCLOSE_STATE_DIR"); v != "" {
		return v
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, appName)
	}
	return filepath.Join(home(), ".local", "share", appName)
}

// ConfigDir returns ~/.config/openclose (or $XDG_CONFIG_HOME/openclose).
// OPENCLOSE_CONFIG_DIR overrides everything; tests use it.
func ConfigDir() string {
	if v := os.Getenv("OPENCLOSE_CONFIG_DIR"); v != "" {
		return v
	}
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return filepath.Join(v, appName)
	}
	return filepath.Join(home(), ".config", appName)
}

// CAKeyFile is the proxy CA private key (0600).
func CAKeyFile() string { return filepath.Join(StateDir(), "ca.key") }

// CACertFile is the proxy CA certificate in PEM; every CA env var points at it.
func CACertFile() string { return filepath.Join(StateDir(), "ca.pem") }

// CABundleFile is the system bundle plus the openclose CA, for tools that
// replace rather than extend their trust store (SSL_CERT_FILE, CURL_CA_BUNDLE…).
func CABundleFile() string { return filepath.Join(StateDir(), "ca-bundle.pem") }

// AuditDB is the SQLite audit log.
func AuditDB() string { return filepath.Join(StateDir(), "audit.db") }

// ProbeCache is the JSON cache of passed sandbox probes keyed by config hash.
func ProbeCache() string { return filepath.Join(StateDir(), "probe-cache.json") }

// SettingsHashes records the end-of-session hashes of the CLI settings files.
func SettingsHashes() string { return filepath.Join(StateDir(), "settings-hashes.json") }

// PolicyFile is the append-only policy file (bind / allow / allow-read lines).
func PolicyFile() string { return filepath.Join(ConfigDir(), "policy") }

// ShimDir holds the `socat` symlink to the openclose binary that run puts
// on PATH when socat is not installed. It lives under the cache dir, NOT
// the state dir, because the sandbox must be able to read it.
func ShimDir() string {
	if v := os.Getenv("OPENCLOSE_SHIM_DIR"); v != "" {
		return v
	}
	if v := os.Getenv("XDG_CACHE_HOME"); v != "" {
		return filepath.Join(v, appName, "bin")
	}
	return filepath.Join(home(), ".cache", appName, "bin")
}

// EnsureDirs creates the state and config directories with 0700.
func EnsureDirs() error {
	for _, d := range []string{StateDir(), ConfigDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Home returns the user's home directory.
func Home() string { return home() }

func home() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return os.Getenv("HOME")
}
