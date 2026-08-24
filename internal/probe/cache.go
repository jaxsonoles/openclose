package probe

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jaxsonoles/openclose/internal/paths"
)

// MaxAge is how long a passed probe stays valid. Older entries are
// ignored (and dropped on the next Record) so a sandbox that quietly
// regressed is re-probed within a week even if nothing hashed changed.
const MaxAge = 7 * 24 * time.Hour

// Cache is the JSON file of passed probe keys.
type Cache struct {
	path    string
	entries map[string]time.Time
	now     func() time.Time
}

// DefaultCache loads the cache at paths.ProbeCache().
func DefaultCache() (*Cache, error) { return LoadCache(paths.ProbeCache()) }

// LoadCache reads the cache file at path; a missing file is an empty
// cache, a corrupt one is an error (the caller decides whether to
// proceed without a cache).
func LoadCache(path string) (*Cache, error) {
	c := &Cache{path: path, entries: map[string]time.Time{}, now: time.Now}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &c.entries); err != nil {
		return nil, fmt.Errorf("probe: %s: %w", path, err)
	}
	if c.entries == nil {
		c.entries = map[string]time.Time{}
	}
	return c, nil
}

// Passed reports whether key was recorded as passed within MaxAge.
func (c *Cache) Passed(key string) bool {
	at, ok := c.entries[key]
	if !ok {
		return false
	}
	return c.now().Sub(at) < MaxAge
}

// Record marks key as passed at passedAt and writes the file (0600,
// directory 0700). Expired entries are dropped while writing.
func (c *Cache) Record(key string, passedAt time.Time) error {
	c.entries[key] = passedAt
	for k, at := range c.entries {
		if c.now().Sub(at) >= MaxAge {
			delete(c.entries, k)
		}
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c.entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Path returns the cache file's path.
func (c *Cache) Path() string { return c.path }
