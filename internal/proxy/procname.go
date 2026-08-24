package proxy

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// peerProcessName returns the comm name of the local process owning the
// TCP socket peer (its source port) connected to local. It is best
// effort: "" on any failure, and safe when /proc is absent. Only sockets
// visible in /proc/net/tcp{,6} and fds readable by this user are found.
func peerProcessName(peer, local net.Addr) (name string) {
	defer func() {
		if recover() != nil {
			name = ""
		}
	}()
	pt, ok := peer.(*net.TCPAddr)
	if !ok {
		return ""
	}
	lt, ok := local.(*net.TCPAddr)
	if !ok {
		return ""
	}
	inode := socketInode(pt.Port, lt.Port)
	if inode == "" {
		return ""
	}
	pid := pidForSocket(inode)
	if pid == "" {
		return ""
	}
	comm, err := os.ReadFile(filepath.Join("/proc", pid, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(comm))
}

// socketInode finds the inode of the socket whose local port is srcPort
// and remote port is dstPort (i.e. the peer's end of our accepted conn).
func socketInode(srcPort, dstPort int) string {
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 {
				continue
			}
			if hexPort(fields[1]) == srcPort && hexPort(fields[2]) == dstPort {
				_ = f.Close()
				return fields[9]
			}
		}
		_ = f.Close()
	}
	return ""
}

// hexPort extracts the port from an "ADDR:PORT" hex field.
func hexPort(field string) int {
	i := strings.LastIndexByte(field, ':')
	if i < 0 {
		return -1
	}
	b, err := hex.DecodeString(field[i+1:])
	if err != nil || len(b) != 2 {
		return -1
	}
	return int(b[0])<<8 | int(b[1])
}

// pidForSocket scans /proc/*/fd for a link to socket:[inode].
func pidForSocket(inode string) string {
	target := fmt.Sprintf("socket:[%s]", inode)
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, pe := range procs {
		if _, err := strconv.Atoi(pe.Name()); err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", pe.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err == nil && link == target {
				return pe.Name()
			}
		}
	}
	return ""
}
