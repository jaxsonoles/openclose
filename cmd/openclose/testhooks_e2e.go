//go:build e2e

package main

import (
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/jaxsonoles/openclose/internal/proxy"
)

// Test-only hooks, compiled in with `-tags e2e` for the e2e suite:
//
//	OPENCLOSE_TEST_HOSTMAP     "host=ip:port,host=ip:port" — destinations
//	                           the proxy dials instead of resolving
//	OPENCLOSE_TEST_UPSTREAM_CA path to a PEM the proxy trusts upstream
//
// Both print a warning so a stray e2e binary is never mistaken for a
// release build.
func init() {
	hostmap := os.Getenv("OPENCLOSE_TEST_HOSTMAP")
	caFile := os.Getenv("OPENCLOSE_TEST_UPSTREAM_CA")
	if hostmap == "" && caFile == "" {
		return
	}
	fmt.Fprintln(os.Stderr, "openclose: WARNING: e2e test hooks active (OPENCLOSE_TEST_*)")
	testProxyOptions = func(o *proxy.Options) {
		if hostmap != "" {
			o.HostMap = map[string]string{}
			for _, kv := range strings.Split(hostmap, ",") {
				if h, a, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
					o.HostMap[strings.ToLower(h)] = a
				}
			}
		}
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, "openclose: e2e upstream CA:", err)
				os.Exit(1)
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			o.UpstreamRootCAs = pool
		}
	}
}
