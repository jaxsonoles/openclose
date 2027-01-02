package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/paths"
)

// cmdProxy: openclose proxy [--listen addr] [--cli-hosts a,b]
//
// Milestone-1 mode: runs the firewall alone. Point HTTPS_PROXY at the
// printed URL (it holds this run's login) and trust the CA at paths.CACertFile(); real values are
// substituted only toward their bound hosts and every request is logged.
func cmdProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:0", "address to listen on")
	cliHosts := fs.String("cli-hosts", "", "comma-separated hosts toward which real values are scrubbed to placeholders")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: openclose proxy [--listen 127.0.0.1:0] [--cli-hosts host,host]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	root, err := repoRoot()
	if err != nil {
		return fail(err)
	}
	tbl, pol, err := loadTable(root)
	if err != nil {
		return fail(err)
	}
	var hosts []string
	for _, h := range strings.Split(*cliHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	fw, err := startFirewall(tbl, pol, hosts, nil, *listen)
	if err != nil {
		return fail(err)
	}
	defer fw.Close(context.Background())

	printSummary(os.Stderr, tbl)
	fmt.Printf("openclose: proxy listening on %s (session %s)\n", fw.Addr, fw.Session)
	url := adapter.ProxyURL(adapter.SessionConfig{ProxyAddr: fw.Addr, ProxyAuth: fw.Proxy.Credential().Userinfo()})
	fmt.Printf("  export HTTPS_PROXY=%s HTTP_PROXY=%s\n", url, url)
	fmt.Printf("  export SSL_CERT_FILE=%s NODE_EXTRA_CA_CERTS=%s GIT_SSL_CAINFO=%s\n",
		paths.CABundleFile(), paths.CACertFile(), paths.CABundleFile())
	fmt.Println("  eval \"$(openclose env)\"   # placeholders into your shell")
	fmt.Println("openclose: Ctrl-C to stop")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	fw.Close(ctx)
	fmt.Fprintln(os.Stderr, "\nopenclose: proxy stopped;", statsLine(fw))
	return 0
}

func statsLine(fw *firewall) string {
	st := fw.Proxy.Stats()
	var parts []string
	for _, k := range []string{"allowed", "substituted", "scrubbed", "refused", "tls-failed"} {
		if n := st[auditOutcome(k)]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", k, n))
		}
	}
	if len(parts) == 0 {
		return "no requests"
	}
	return strings.Join(parts, " ")
}

func init() { commands["proxy"] = cmdProxy }
