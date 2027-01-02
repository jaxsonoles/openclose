package secrets

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/joho/godotenv"
)

// Directories never descended into by NestedEnvFiles.
var skipDirs = map[string]bool{
	"node_modules": true,
	".git":         true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
}

// FindRoot walks up from cwd to the nearest directory containing a `.git`
// entry (directory or file, so worktrees count). If none is found it
// returns cwd itself. The result is absolute and cleaned.
func FindRoot(cwd string) string {
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return cwd
	}
	dir := abs
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return abs
		}
		dir = parent
	}
}

// isEnvName reports whether a basename is `.env` or `.env.<anything>`.
func isEnvName(name string) bool {
	return name == ".env" || strings.HasPrefix(name, ".env.")
}

// IsExampleEnv reports whether a `.env*` basename is an example, sample,
// template or dist file: one that documents keys rather than holding real
// values. Such files are neither parsed nor put on the deny-read list.
// The check is case-insensitive.
func IsExampleEnv(name string) bool {
	n := strings.ToLower(name)
	for _, suf := range []string{".example", ".sample", ".template", ".dist"} {
		if strings.HasSuffix(n, suf) {
			return true
		}
	}
	return strings.Contains(n, "example")
}

// looksLikeTemplate is a wider IsExampleEnv that also knows names such as
// `.env.sample.local`. Such a file is still read and protected, since it may
// hold real values, but it does not decide where a secret goes.
func looksLikeTemplate(name string) bool {
	n := strings.ToLower(name)
	for _, word := range []string{"example", "sample", "template"} {
		if strings.Contains(n, word) {
			return true
		}
	}
	for _, part := range strings.FieldsFunc(n, func(r rune) bool { return strings.ContainsRune(".-_", r) }) {
		if part == "dist" || part == "tmpl" {
			return true
		}
	}
	return false
}

// EnvFiles returns the absolute paths of the secret-bearing dotenv files in
// root, non-recursively: `.env` and every `.env.*` that is not an example
// file (see IsExampleEnv). Directories are skipped.
//
// Order is the load precedence: `.env` first, then the rest sorted by
// name. Callers put every returned path on the sandbox deny-read list.
func EnvFiles(root string) ([]string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if !isEnvName(name) || IsExampleEnv(name) {
			continue
		}
		// Follow symlinks so a `.env -> ../shared.env` link is still
		// treated as a file; skip anything that is (or points at) a dir.
		info, err := os.Stat(filepath.Join(abs, name))
		if err != nil || info.IsDir() {
			continue
		}
		files = append(files, filepath.Join(abs, name))
	}
	sortEnvFiles(files)
	return files, nil
}

// sortEnvFiles orders paths so `.env` comes first and the rest are by name.
func sortEnvFiles(files []string) {
	sort.SliceStable(files, func(i, j int) bool {
		bi, bj := filepath.Base(files[i]), filepath.Base(files[j])
		if bi == ".env" {
			return bj != ".env"
		}
		if bj == ".env" {
			return false
		}
		return bi < bj
	})
}

// NestedEnvFiles finds secret-bearing `.env*` files strictly below root
// (the root's own files are covered by EnvFiles) so `doctor` can warn that
// they are neither classified nor deny-read. node_modules, .git, vendor,
// dist and build are never entered. maxDepth bounds how many directory
// levels below root are searched; a value <= 0 means unlimited. Read
// errors are skipped, not reported; the result is sorted and absolute.
func NestedEnvFiles(root string, maxDepth int) []string {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	var found []string
	_ = filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if path == abs {
			return nil
		}
		rel, rerr := filepath.Rel(abs, path)
		if rerr != nil {
			return nil
		}
		// levels = how many directories below root contain this entry's
		// parent; a dir directly in root is level 1, a file in it level 1.
		seps := strings.Count(rel, string(filepath.Separator))
		if d.IsDir() {
			level := seps + 1
			if skipDirs[d.Name()] || (maxDepth > 0 && level > maxDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		// seps == 0 is a file directly in root: handled by EnvFiles.
		if seps < 1 {
			return nil
		}
		if isEnvName(d.Name()) && !IsExampleEnv(d.Name()) {
			found = append(found, path)
		}
		return nil
	})
	sort.Strings(found)
	return found
}

// Load discovers the root's dotenv files (EnvFiles), parses them with
// godotenv and classifies every variable into the returned Table using the
// built-in binding table.
//
// Precedence is deterministic: `.env` is read first, then `.env.*` in name
// order, and a later file overrides an earlier one for the same variable.
// A root with no dotenv files yields an empty table, not an error.
func Load(root string) (*Table, error) {
	files, err := EnvFiles(root)
	if err != nil {
		return nil, err
	}
	var vars []Var
	for _, f := range files {
		m, err := godotenv.Read(f)
		if err != nil {
			return nil, fmt.Errorf("secrets: parse %s: %w", filepath.Base(f), err)
		}
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		src := filepath.Base(f)
		for _, k := range names {
			vars = append(vars, Var{Name: k, Value: m[k], Source: src})
		}
	}
	return New(vars, files, Builtins()), nil
}
