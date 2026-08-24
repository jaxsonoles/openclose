package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/jaxsonoles/openclose/internal/secrets"
)

// cmdEnv prints the environment an agent CLI would receive for this repo:
// every secret as its placeholder, every clear variable as-is. Real values
// are never printed. With --summary only the classification is shown.
func cmdEnv(args []string) int {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	summary := fs.Bool("summary", false, "print the classification, not the variables")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: openclose env [--summary]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	root, err := repoRoot()
	if err != nil {
		return fail(err)
	}
	tbl, _, err := loadTable(root)
	if err != nil {
		return fail(err)
	}
	if *summary {
		printSummary(os.Stdout, tbl)
		return 0
	}
	for _, v := range tbl.ClearVars() {
		fmt.Printf("%s=%s\n", v.Name, shellQuote(v.Value))
	}
	for _, s := range tbl.Secrets() {
		fmt.Printf("%s=%s\n", s.Name, s.Placeholder)
	}
	fmt.Printf("%s=1\n", secrets.SandboxEnv)
	printSummary(os.Stderr, tbl)
	return 0
}

func printSummary(w *os.File, tbl *secrets.Table) {
	files := tbl.Files()
	if len(files) == 0 {
		fmt.Fprintln(w, "openclose: no .env files in repo root; nothing to protect")
		return
	}
	fmt.Fprintf(w, "openclose: %d file(s): %s\n", len(files), strings.Join(baseNames(files), ", "))
	bound := 0
	for _, s := range tbl.Secrets() {
		if len(s.Hosts) > 0 {
			bound++
		}
	}
	fmt.Fprintf(w, "openclose: %d secret(s), %d bound, %d clear variable(s)\n",
		len(tbl.Secrets()), bound, len(tbl.ClearVars()))
	for _, s := range tbl.Secrets() {
		hosts := "(unbound: never substituted)"
		if len(s.Hosts) > 0 {
			hosts = strings.Join(s.Hosts, ", ")
			if s.Body {
				hosts += " [body]"
			}
		}
		fmt.Fprintf(w, "  %-32s -> %s\n", s.Name, hosts)
	}
	for _, wn := range tbl.Warnings() {
		fmt.Fprintf(w, "  warning [%s] %s: %s\n", wn.Kind, wn.Name, wn.Message)
	}
}

func baseNames(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if i := strings.LastIndex(p, "/"); i >= 0 {
			p = p[i+1:]
		}
		out = append(out, p)
	}
	return out
}

// shellQuote single-quotes a value for `eval "$(openclose env)"` use.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-_./:@%+=", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func init() { commands["env"] = cmdEnv }
