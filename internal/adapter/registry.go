package adapter

import (
	"fmt"
	"sort"
	"strings"
)

// Registry returns every adapter keyed by Name. A fresh map is returned on
// each call; the CLI values themselves are shared. Nothing outside this
// package refers to a specific adapter variable: callers go through Lookup.
func Registry() map[string]*CLI {
	return map[string]*CLI{
		claude.Name:  claude,
		codex.Name:   codex,
		fakeCLI.Name: fakeCLI,
	}
}

// Lookup returns the adapter for name or an error naming the known ones.
func Lookup(name string) (*CLI, error) {
	reg := Registry()
	if c, ok := reg[name]; ok {
		return c, nil
	}
	names := make([]string, 0, len(reg))
	for n := range reg {
		names = append(names, n)
	}
	sort.Strings(names)
	return nil, fmt.Errorf("adapter: unknown CLI %q (known: %s)", name, strings.Join(names, ", "))
}

// Names returns the registered adapter names, sorted.
func Names() []string {
	reg := Registry()
	names := make([]string, 0, len(reg))
	for n := range reg {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
