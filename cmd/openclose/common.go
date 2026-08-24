package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/policy"
	"github.com/jaxsonoles/openclose/internal/secrets"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

// repoRoot finds the repo root for the current directory.
func repoRoot() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return secrets.FindRoot(cwd), nil
}

// loadTable discovers and classifies the repo's .env files and applies the
// user's policy bindings. Policy binds naming a variable this repo does not
// have are skipped (the policy file is global); every other bind error is
// fatal because a wrong binding is a security decision.
func loadTable(root string) (*secrets.Table, policy.Policy, error) {
	pol, err := policy.Load(paths.PolicyFile())
	if err != nil {
		return nil, pol, err
	}
	tbl, err := secrets.Load(root)
	if err != nil {
		return nil, pol, err
	}
	for _, b := range pol.Binds {
		if err := tbl.Bind(b.Name, b.Host, b.Body); err != nil {
			if errors.Is(err, secrets.ErrUnknownSecret) {
				continue
			}
			return nil, pol, fmt.Errorf("policy bind %s: %w", b.Name, err)
		}
	}
	return tbl, pol, nil
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "openclose: %v\n", err)
	return 1
}

func init() {
	commands["version"] = func([]string) int {
		fmt.Println("openclose", version)
		return 0
	}
}
