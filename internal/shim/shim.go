// Package shim is a minimal stand-in for socat, which Claude Code's Linux
// sandbox requires but which is not installed on every machine.
//
// It implements exactly the two address forms the sandbox runtime uses:
//
//	socat UNIX-LISTEN:<path>,fork,reuseaddr TCP:localhost:<port>[,opts]
//	socat TCP-LISTEN:<port>,fork,reuseaddr UNIX-CONNECT:<path>
//
// Anything else exits 1 with a message naming the real socat. openclose
// run installs a `socat` symlink to its own binary on PATH only when no
// socat is found; the openclose binary detects argv[0] == "socat" and
// calls Run.
package shim

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
)

// Name is the basename openclose answers to as a shim.
const Name = "socat"

// Run executes the shim with socat-style args (without argv[0]).
func Run(args []string) int {
	if len(args) != 2 {
		fmt.Fprintf(os.Stderr, "openclose socat shim: expected 2 addresses, got %d; install socat for anything else\n", len(args))
		return 1
	}
	ln, err := listen(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "openclose socat shim:", err)
		return 1
	}
	defer ln.Close()
	dk, da, err := parse(args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "openclose socat shim:", err)
		return 1
	}
	if dk != "TCP" && dk != "UNIX-CONNECT" {
		fmt.Fprintf(os.Stderr, "openclose socat shim: unsupported destination %q; install socat\n", dk)
		return 1
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0
			}
			continue
		}
		go relay(c, dk, da)
	}
}

// parse splits "KIND:arg,opt,opt" into kind and arg, ignoring options.
func parse(a string) (kind, arg string, err error) {
	head := strings.SplitN(a, ",", 2)[0]
	kv := strings.SplitN(head, ":", 2)
	if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
		return "", "", fmt.Errorf("cannot parse address %q", a)
	}
	return kv[0], kv[1], nil
}

func listen(a string) (net.Listener, error) {
	kind, arg, err := parse(a)
	if err != nil {
		return nil, err
	}
	switch kind {
	case "TCP-LISTEN":
		return net.Listen("tcp", "127.0.0.1:"+arg)
	case "UNIX-LISTEN":
		_ = os.Remove(arg)
		return net.Listen("unix", arg)
	}
	return nil, fmt.Errorf("unsupported listen address %q; install socat", kind)
}

func dial(kind, arg string) (net.Conn, error) {
	switch kind {
	case "TCP":
		return net.Dial("tcp", strings.Replace(arg, "localhost", "127.0.0.1", 1))
	case "UNIX-CONNECT":
		return net.Dial("unix", arg)
	}
	return nil, fmt.Errorf("unsupported dial %q", kind)
}

type closeWriter interface{ CloseWrite() error }

func relay(c net.Conn, dk, da string) {
	defer c.Close()
	u, err := dial(dk, da)
	if err != nil {
		return
	}
	defer u.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	go pipe(u, c)
	go pipe(c, u)
	wg.Wait()
}
