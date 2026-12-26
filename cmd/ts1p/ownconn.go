package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

var (
	errForeignConn = errors.New("connection opened by another user")
	errNoSocket    = errors.New("no such socket in the kernel's table")
)

// checkOwnConn returns nil if a process of our own user opened the loopback TCP
// connection from remote to local. The kernel's socket table names the owner;
// the unit has a user to itself, and root needs no trick to read our memory.
func checkOwnConn(remote, local net.Addr) error {
	r, ok1 := remote.(*net.TCPAddr)
	l, ok2 := local.(*net.TCPAddr)

	if !ok1 || !ok2 {
		return fmt.Errorf("%w: not TCP", errNoSocket)
	}

	path := "/proc/self/net/tcp6"
	if l.AddrPort().Addr().Unmap().Is4() {
		path = "/proc/self/net/tcp"
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	uid, err := socketOwner(f, r.AddrPort(), l.AddrPort())
	if err != nil {
		return err
	}

	if uid != os.Getuid() {
		return fmt.Errorf("%w: uid %d", errForeignConn, uid)
	}

	return nil
}

// socketOwner returns the uid of the socket bound to local and connected to
// remote, from a table in the format of /proc/net/tcp.
func socketOwner(table io.Reader, local, remote netip.AddrPort) (int, error) {
	wantLocal, wantRemote := procAddr(local), procAddr(remote)

	sc := bufio.NewScanner(table)
	for sc.Scan() {
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid ...
		f := strings.Fields(sc.Text())
		if len(f) > 7 && f[1] == wantLocal && f[2] == wantRemote {
			return strconv.Atoi(f[7])
		}
	}

	err := sc.Err()
	if err != nil {
		return 0, err
	}

	return 0, errNoSocket
}

// procAddr formats ap as /proc/net/tcp does: the address as 32-bit words in host
// byte order, then the port.
func procAddr(ap netip.AddrPort) string {
	b := ap.Addr().Unmap().AsSlice()
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}

	return strings.ToUpper(hex.EncodeToString(b)) + fmt.Sprintf(":%04X", ap.Port())
}
