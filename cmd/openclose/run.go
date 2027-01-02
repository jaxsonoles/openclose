package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/probe"
	"github.com/jaxsonoles/openclose/internal/proxy"
	"github.com/jaxsonoles/openclose/internal/settings"
)

// cmdRun: openclose run [--no-probe] -- <cli> [args...]
//
// Ordering (design doc, "openclose run"):
//
//	CA → discover+classify → preflight (adapter, hostile settings, version)
//	→ required binaries (socat shim) → start proxy → session settings
//	→ start hash + drift check → probe (cached) → exec CLI with placeholders
//	→ CLI exits / signal → end hash → record → exit with the CLI's code
//
// Nothing in the repo is ever mutated.
func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	noProbe := fs.Bool("no-probe", false, "skip the sandbox enforcement probe (NOT recommended)")
	quiet := fs.Bool("quiet", false, "print only warnings and errors")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: openclose run [--no-probe] -- <claude|codex> [cli args...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		fs.Usage()
		return 2
	}
	cliName, cliArgs := rest[0], rest[1:]

	cli, err := adapter.Lookup(cliName)
	if err != nil {
		return fail(err)
	}
	ctx := context.Background()
	say := func(format string, a ...any) {
		if !*quiet {
			fmt.Fprintf(os.Stderr, "openclose: "+format+"\n", a...)
		}
	}

	// CA + state dirs.
	if err := paths.EnsureDirs(); err != nil {
		return fail(err)
	}
	if _, err := proxy.EnsureCA(paths.CAKeyFile(), paths.CACertFile(), paths.CABundleFile()); err != nil {
		return fail(fmt.Errorf("CA: %w", err))
	}

	// Discover + classify.
	root, err := repoRoot()
	if err != nil {
		return fail(err)
	}
	tbl, pol, err := loadTable(root)
	if err != nil {
		return fail(err)
	}

	// Preflight.
	version, err := preflight(ctx, cli, root)
	if err != nil {
		return fail(err)
	}
	shimDir, err := ensureRequiredBinaries(cli)
	if err != nil {
		return fail(err)
	}
	if shimDir != "" {
		say("socat not installed; using the openclose shim from %s", shimDir)
	}

	// Proxy.
	fw, err := startFirewall(tbl, pol, cli.Hosts, cli.CredentialPatterns, "127.0.0.1:0")
	if err != nil {
		return fail(err)
	}
	defer fw.Close(context.Background())

	// Session settings. The file is generated once to learn its path, then
	// re-rendered with that path on the deny-write set.
	cfg := buildSession(cli, root, fw.Addr, tbl, pol)
	cfg.ProxyAuth = fw.Proxy.Credential().Userinfo()
	settingsPath, cleanup, err := settings.Generate(cli, cfg)
	if err != nil {
		return fail(err)
	}
	defer cleanup()
	baseDenyWrite := append([]string(nil), cfg.DenyWrite...)
	cfg.DenyWrite = append(cfg.DenyWrite, settingsPath)
	settingsBytes, err := cli.RenderSettings(cfg)
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(settingsPath, settingsBytes, 0o600); err != nil {
		return fail(err)
	}

	// Start hash + drift since last session.
	hashed := cli.SettingsFilesFor(root)
	startHashes, err := settings.HashFiles(hashed)
	if err != nil {
		return fail(fmt.Errorf("hash settings: %w", err))
	}
	changes, err := settings.Check(cli, startHashes)
	if err != nil {
		return fail(err)
	}
	if settings.Refuses(changes) {
		fmt.Fprint(os.Stderr, settings.Banner(changes))
		fmt.Fprintln(os.Stderr, "openclose: the agent CLI's settings changed since the last session; review them, then run `openclose doctor --ack-drift`")
		return 1
	} else if len(changes) > 0 && !*quiet {
		fmt.Fprint(os.Stderr, settings.Banner(changes))
	}

	// Probe.
	if *noProbe {
		fmt.Fprintln(os.Stderr, "openclose: WARNING: sandbox enforcement probe skipped (--no-probe)")
	} else {
		bwrapVersion, err := probe.BwrapVersion()
		if err != nil {
			return fail(fmt.Errorf("bwrap: %w (the CLI sandbox needs bubblewrap)", err))
		}
		// The cache key is computed over settings rendered with a fixed
		// proxy address: the real port and login are random per session and
		// must not invalidate a pass earned under the same configuration.
		// Likewise the session settings file path (a fresh temp dir each
		// run) is left out of the keyed deny-write set.
		keyCfg := cfg
		keyCfg.ProxyAddr = "127.0.0.1:0"
		keyCfg.ProxyAuth = ""
		keyCfg.DenyWrite = baseDenyWrite
		keyBytes, err := cli.RenderSettings(keyCfg)
		if err != nil {
			return fail(err)
		}
		key := probe.Key(cli, version, bwrapVersion, keyBytes, cfg.DenyRead, baseDenyWrite)
		cache, err := probe.DefaultCache()
		if err != nil {
			return fail(fmt.Errorf("probe cache: %w", err))
		}
		res, cached, err := probe.Ensure(ctx, cli, cfg, key, cache, probe.RunOptions{
			Env: prependPath(os.Environ(), shimDir),
		})
		if err != nil {
			return fail(fmt.Errorf("probe: %w", err))
		}
		if !res.Passed {
			fmt.Fprintln(os.Stderr, "openclose: refusing to start: the sandbox is not enforcing the session")
			for _, f := range res.Failures {
				fmt.Fprintf(os.Stderr, "  - %s\n", f)
			}
			return 1
		}
		if cached {
			say("sandbox enforcement verified (cached)")
		} else {
			say("sandbox enforcement verified in %s", res.Duration.Round(100*time.Millisecond))
			for _, n := range res.Notes {
				say("  note: %s", n)
			}
		}
	}

	// Exec.
	if !*quiet {
		printSummary(os.Stderr, tbl)
	}
	say("proxy %s, session %s, %d host(s) allowlisted", fw.Addr, fw.Session, len(cfg.AllowedDomains))
	cmd := exec.Command(cli.Binary, append(cli.SessionArgs(settingsPath), cliArgs...)...)
	cmd.Env = childEnv(cli, cfg, tbl, shimDir)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return fail(fmt.Errorf("start %s: %w", cli.Name, err))
	}

	// Forward termination signals; SIGINT reaches the child from the
	// terminal's process group on its own.
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGHUP, os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
loop:
	for {
		select {
		case s := <-sig:
			if s != os.Interrupt {
				_ = cmd.Process.Signal(s)
			}
		case waitErr = <-done:
			break loop
		}
	}
	signal.Stop(sig)
	exitCode := 0
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		exitCode = ee.ExitCode()
		if exitCode < 0 {
			exitCode = 128 // killed by signal
		}
	} else if waitErr != nil {
		fmt.Fprintf(os.Stderr, "openclose: %s: %v\n", cli.Name, waitErr)
		exitCode = 1
	}

	// End hash. In-session drift is recorded against the START state so
	// the next run refuses until acknowledged.
	endHashes, err := settings.HashFiles(hashed)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openclose: hash settings at exit: %v\n", err)
	} else {
		drift := settings.MarkInformational(cli, settings.Drift(settings.Record{CLI: cli.Name, Hashes: startHashes}, endHashes))
		if len(drift) > 0 {
			fmt.Fprint(os.Stderr, settings.Banner(drift))
		}
		record := endHashes
		if settings.Refuses(drift) {
			record = startHashes
		}
		if err := settings.RecordEnd(cli.Name, fw.Session, record); err != nil {
			fmt.Fprintf(os.Stderr, "openclose: record settings hashes: %v\n", err)
		}
	}

	ctxClose, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	fw.Close(ctxClose)
	say("session %s ended: %s (openclose log --session %s)", fw.Session, statsLine(fw), fw.Session)
	return exitCode
}

func init() { commands["run"] = cmdRun }
