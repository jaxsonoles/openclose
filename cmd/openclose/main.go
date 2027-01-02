// Command openclose is a secret firewall and audit log for coding agents.
//
//	openclose run -- <cli> [args...]   protected session
//	openclose proxy                    standalone proxy (set HTTPS_PROXY by hand)
//	openclose env                      print the placeholder environment
//	openclose bind NAME host [--body]  bind a secret to an exact host
//	openclose allow host               allow an egress host
//	openclose allow-http host          let bound secrets go to host over plain http
//	openclose allow-read path          let the agent read a denied path
//	openclose log [--refused]          read the audit log
//	openclose doctor [--ack-drift]     environment checks
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jaxsonoles/openclose/internal/shim"
)

const usage = `openclose — secret firewall and audit log for coding agents

usage: openclose <command> [args]

  run -- <cli> [args...]   start a protected session (claude)
  proxy                    run the proxy alone; set HTTPS_PROXY yourself
  env                      print the placeholder environment for this repo
  bind NAME host [--body]  reveal secret NAME only to host
  allow host               permit egress to host
  allow-http host          let bound secrets go to host over plain http
  allow-read path          let the agent read path
  log [--refused]          show the audit log
  doctor [--ack-drift]     check the environment
  version
`

type command func(args []string) int

var commands = map[string]command{}

func main() {
	// Invoked through the `socat` symlink that run installs on PATH when
	// socat is missing: behave as the minimal relay Claude's sandbox needs.
	if filepath.Base(os.Args[0]) == shim.Name {
		os.Exit(shim.Run(os.Args[1:]))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	name := os.Args[1]
	switch name {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	}
	cmd, ok := commands[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "openclose: unknown command %q\n\n%s", name, usage)
		os.Exit(2)
	}
	os.Exit(cmd(os.Args[2:]))
}
