package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/policy"
)

// cmdBind: openclose bind NAME host [--body]
func cmdBind(args []string) int {
	fs := flag.NewFlagSet("bind", flag.ContinueOnError)
	body := fs.Bool("body", false, "also substitute the placeholder inside request bodies")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: openclose bind NAME host [--body]")
		fs.PrintDefaults()
	}
	// Accept the flag before or after the positionals.
	pos, flags := splitArgs(args)
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	if len(pos) != 2 {
		fs.Usage()
		return 2
	}
	name, host := pos[0], pos[1]
	if err := policy.AppendBind(paths.PolicyFile(), name, host, *body); err != nil {
		return fail(err)
	}
	extra := ""
	if *body {
		extra = " (including request bodies)"
	}
	fmt.Printf("openclose: %s may be revealed to %s%s\n", name, host, extra)
	return 0
}

// cmdAllow: openclose allow host
func cmdAllow(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: openclose allow host")
		return 2
	}
	if err := policy.AppendAllow(paths.PolicyFile(), args[0]); err != nil {
		return fail(err)
	}
	fmt.Printf("openclose: egress to %s allowed\n", args[0])
	return 0
}

// cmdAllowHTTP: openclose allow-http host
func cmdAllowHTTP(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: openclose allow-http host")
		return 2
	}
	if err := policy.AppendAllowHTTP(paths.PolicyFile(), args[0]); err != nil {
		return fail(err)
	}
	fmt.Printf("openclose: secrets bound to %s may be sent to it over unencrypted http\n", args[0])
	return 0
}

// cmdAllowRead: openclose allow-read path
func cmdAllowRead(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: openclose allow-read /absolute/path")
		return 2
	}
	p := args[0]
	if !filepath.IsAbs(p) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return fail(err)
		}
		p = abs
	}
	if err := policy.AppendAllowRead(paths.PolicyFile(), p); err != nil {
		return fail(err)
	}
	fmt.Printf("openclose: the agent may read %s\n", p)
	return 0
}

// splitArgs separates positionals from flag-looking args so flags may
// appear anywhere.
func splitArgs(args []string) (pos, flags []string) {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
		} else {
			pos = append(pos, a)
		}
	}
	return pos, flags
}

func init() {
	commands["bind"] = cmdBind
	commands["allow"] = cmdAllow
	commands["allow-http"] = cmdAllowHTTP
	commands["allow-read"] = cmdAllowRead
}
