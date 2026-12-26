package main

import (
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSocketOwner(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 1 1
   1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1234        0 2 1
`

	client, server := netip.MustParseAddrPort("127.0.0.1:50000"), netip.MustParseAddrPort("127.0.0.1:8080")

	uid, err := socketOwner(strings.NewReader(table), client, server)
	require.NoError(t, err)
	require.Equal(t, 1234, uid)

	_, err = socketOwner(strings.NewReader(table), server, client)
	require.ErrorIs(t, err, errNoSocket)
}

func TestCheckOwnConn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc/net/tcp")
	}

	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(addr, func(t *testing.T) {
			var lc net.ListenConfig

			l, err := lc.Listen(t.Context(), "tcp", addr)
			require.NoError(t, err)

			defer l.Close()

			var d net.Dialer

			c, err := d.DialContext(t.Context(), "tcp", l.Addr().String())
			require.NoError(t, err)

			defer c.Close()

			s, err := l.Accept()
			require.NoError(t, err)

			defer s.Close()

			require.NoError(t, checkOwnConn(s.RemoteAddr(), s.LocalAddr()))

			gone := &net.TCPAddr{IP: s.RemoteAddr().(*net.TCPAddr).IP, Port: 1}
			require.ErrorIs(t, checkOwnConn(gone, s.LocalAddr()), errNoSocket)
		})
	}
}
