package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/jaxsonoles/openclose/internal/doctor"
)

// cmdDoctor: openclose doctor [--ack-drift]
func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	ack := fs.Bool("ack-drift", false, "accept the current CLI settings files as the new baseline")
	noProbe := fs.Bool("no-probe", false, "skip the live sandbox probe (it costs one model turn for claude)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: openclose doctor [--ack-drift] [--no-probe]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	doctorProbe = !*noProbe
	ctx := context.Background()
	root, err := repoRoot()
	if err != nil {
		return fail(err)
	}

	fmt.Println("host")
	env := doctor.Environment(ctx)
	fmt.Print(doctor.Format(env))

	fmt.Printf("\nrepo %s\n", root)
	repo := doctor.Repo(ctx, root)
	fmt.Print(doctor.Format(repo))

	extra := doctorCLIChecks(ctx, root, *ack)
	if len(extra.Checks) > 0 {
		fmt.Println("\ncli")
		fmt.Print(doctor.Format(extra))
	}

	if env.Fatal() || repo.Fatal() || extra.Fatal() {
		fmt.Fprintln(os.Stderr, "\nopenclose: doctor found blocking problems")
		return 1
	}
	return 0
}

// doctorCLIChecks runs the adapter-dependent checks (installed CLI
// versions, settings drift, live probe, TLS failures). Wired up once the
// adapter, settings, probe and audit packages land.
var doctorCLIChecks = func(ctx context.Context, root string, ackDrift bool) doctor.Report {
	return doctor.Report{}
}

func init() { commands["doctor"] = cmdDoctor }
