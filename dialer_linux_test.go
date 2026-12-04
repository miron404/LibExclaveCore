//go:build linux

package libexclavecore

import (
	"context"
	"net"
	"testing"

	vnet "github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
	"golang.org/x/sys/unix"
)

type testProtector struct{ calls int }

func (p *testProtector) Protect(int32) bool { p.calls++; return true }

// Use the Android dialer's real socket/connect/FileConn path with a stand-in
// for VpnService.protect. Inspect the duplicated socket after DialSystem.
func TestProtectedTCPKeepalive(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	protector := new(testProtector)
	internet.UseAlternativeSystemDialer(&protectedDialer{protector: protector})
	defer internet.UseAlternativeSystemDialer(nil)
	policy, err := internet.NewTCPKeepalivePolicy(3600, 120)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                  string
		ctx                   context.Context
		opt                   *internet.SocketConfig
		idle, interval, count int
	}{
		{"default", context.Background(), nil, 240, 15, 3},
		{"custom", policy.WithContext(context.Background()), nil, 3600, 120, 3},
		{"explicit idle", policy.WithContext(context.Background()), &internet.SocketConfig{TcpKeepAliveIdle: 56}, 56, 15, 9},
		{"explicit interval", policy.WithContext(context.Background()), &internet.SocketConfig{TcpKeepAliveInterval: 24}, 15, 24, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := l.Addr().(*net.TCPAddr)
			c, err := internet.DialSystem(tc.ctx, vnet.TCPDestination(vnet.IPAddress(addr.IP), vnet.Port(addr.Port)), tc.opt)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			peer, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			raw, err := c.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			if err := raw.Control(func(fd uintptr) {
				for _, opt := range []struct{ level, key, want int }{
					{unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1}, {unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, tc.idle},
					{unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, tc.interval}, {unix.IPPROTO_TCP, unix.TCP_KEEPCNT, tc.count}, {unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 0},
				} {
					got, err := unix.GetsockoptInt(int(fd), opt.level, opt.key)
					if err != nil || got != opt.want {
						t.Errorf("option %d = %d, %v; want %d", opt.key, got, err, opt.want)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
	if protector.calls != 4 {
		t.Errorf("protect called %d times", protector.calls)
	}
}
