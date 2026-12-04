//go:build linux

package nat

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	vnet "github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/libexclavecore/tun"
	"golang.org/x/sys/unix"
)

// This opt-in integration test requires an isolated Linux network namespace,
// a TUN device and CAP_NET_ADMIN. The ordinary suite uses virtual time.
type acceptedTCP struct {
	tun.Handler
	connections chan net.Conn
}

func (h *acceptedTCP) NewConnection(_, _ vnet.Destination, conn net.Conn) {
	h.connections <- conn
}

func TestIdleConnectionsThroughSystemTun(t *testing.T) {
	if os.Getenv("EXCLAVE_TEST_TUN") != "1" {
		t.Skip("requires a dedicated Linux network namespace")
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	req, err := unix.NewIfreq("exclavetest0")
	if err != nil {
		t.Fatal(err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	dev := req.Name()
	runIP := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, output)
		}
	}
	runIP("link", "set", dev, "up")
	runIP("addr", "add", "10.33.0.1/24", "dev", dev)
	runIP("-6", "addr", "add", "fd33::1/64", "dev", dev)
	runIP("route", "add", "198.51.100.8/32", "dev", dev)
	runIP("-6", "route", "add", "2001:db8:4::8/128", "dev", dev)
	h := &acceptedTCP{connections: make(chan net.Conn, 2)}
	system, err := NewWithTCPKeepalive(int32(fd), 1500, h, netip.MustParseAddr("10.33.0.1"), netip.MustParseAddr("fd33::1"), true, false, nil, 240, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	var clients, servers []net.Conn
	for _, target := range []string{"198.51.100.8:443", "[2001:db8:4::8]:443"} {
		// Only the accepted socket can originate a keepalive during the idle period.
		dialer := net.Dialer{Timeout: 8 * time.Second, KeepAlive: -1}
		client, err := dialer.Dial("tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		select {
		case server := <-h.connections:
			defer server.Close()
			clients = append(clients, client)
			servers = append(servers, server)
		case <-time.After(8 * time.Second):
			t.Fatal("forwarder did not deliver connection")
		}
	}
	transfer := func(src, dst net.Conn, payload []byte) {
		t.Helper()
		if err := dst.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := src.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(dst, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("read %q: %v", got, err)
		}
	}
	for i := range clients {
		transfer(clients[i], servers[i], []byte("before idle"))
	}
	// The production timeout and ticker both use 300 seconds. Check after each
	// tick without looking the mapping up through the activity-refreshing API.
	if !testing.Short() {
		table := system.tcpForwarder.tcpNAT
		for cycle := 1; cycle <= 2; cycle++ {
			time.Sleep(305 * time.Second)
			for _, server := range servers {
				port := uint16(server.RemoteAddr().(*net.TCPAddr).Port)
				table.portAccess.RLock()
				s := table.portMap[port]
				table.portAccess.RUnlock()
				if s == nil {
					t.Fatalf("port %d expired in cycle %d", port, cycle)
				}
				s.Lock()
				age := time.Since(s.lastActive)
				s.Unlock()
				t.Logf("cycle %d port %d last translated packet %s ago", cycle, port, age.Round(time.Second))
				if age > 250*time.Second {
					t.Fatalf("keepalive failed to refresh port %d", port)
				}
			}
		}
	}
	for i := range clients {
		transfer(servers[i], clients[i], []byte(fmt.Sprintf("after idle %d", i)))
		transfer(clients[i], servers[i], []byte("acknowledged"))
	}
}
