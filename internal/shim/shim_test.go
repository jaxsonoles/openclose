package shim

import (
	"bufio"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestRelayUnixToTCP mirrors the host side of Claude's sandbox bridge:
// UNIX-LISTEN:<sock> -> TCP:localhost:<port>.
func TestRelayUnixToTCP(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write([]byte("echo:" + line))
			}(c)
		}
	}()

	sock := filepath.Join(t.TempDir(), "bridge.sock")
	port := upstream.Addr().(*net.TCPAddr).Port
	go Run([]string{
		"UNIX-LISTEN:" + sock + ",fork,reuseaddr",
		"TCP:localhost:" + strconv.Itoa(port) + ",keepalive",
	})

	var c net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("shim never listened: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got != "echo:hello\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRunRejectsUnknownForms(t *testing.T) {
	if rc := Run([]string{"-", "PROXY:localhost:h:p"}); rc != 1 {
		t.Fatalf("expected exit 1, got %d", rc)
	}
	if rc := Run([]string{"TCP-LISTEN:0"}); rc != 1 {
		t.Fatalf("expected exit 1 for one arg, got %d", rc)
	}
}

