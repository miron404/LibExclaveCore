//go:build linux

package nat

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestLocalAcceptedSocket(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		idle, interval         int32
		wantIdle, wantInterval int
	}{
		{"default", 0, 0, 75, 15}, {"min", 15, 5, 15, 5}, {"max", 240, 120, 240, 120},
	} {
		for _, host := range []string{"127.0.0.1", "::1"} {
			t.Run(tc.name+"/"+host, func(t *testing.T) {
				listener, err := listenLocalTCP(host == "::1", tc.idle, tc.interval)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				peer, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: net.ParseIP(host), Port: listener.Addr().(*net.TCPAddr).Port})
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				conn, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				raw, err := conn.(*net.TCPConn).SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				if err := raw.Control(func(fd uintptr) {
					for _, opt := range []struct{ level, key, want int }{
						{unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1}, {unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, tc.wantIdle},
						{unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, tc.wantInterval}, {unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 9},
						{unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 0},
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
	}
	for _, pair := range [][2]int32{{14, 15}, {241, 15}, {75, 4}, {75, 121}, {-1, 15}} {
		if l, err := listenLocalTCP(false, pair[0], pair[1]); err == nil {
			l.Close()
			t.Errorf("accepted invalid values %v", pair)
		}
	}
}

// Exercise both translation directions and the production 300-second ticker
// with virtual time. A lost reply leaves the probe's inverse lookup intact.
func TestLocalKeepaliveNAT(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "2001:db8::1"} {
		t.Run(host, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fds[0])
				defer unix.Close(fds[1])
				base := netip.MustParseAddr(host)
				tun := &SystemTun{dev: int32(fds[0])}
				f := &tcpForwarder{tun: tun, addr4: base, addr4Next: base.Next(), addr6: base, addr6Next: base.Next(), port: 4321, tcpNAT: newTCPNAT(ctx, 300*time.Second)}
				tun.tcpForwarder = f
				src := netip.AddrPortFrom(base, 21345)
				dst := netip.AddrPortFrom(base.Next().Next(), 443)
				port := f.tcpNAT.Lookup(src, dst)
				accepted := netip.AddrPortFrom(base, f.port)
				translated := netip.AddrPortFrom(base.Next(), port)
				synctest.Wait()
				checkPacket := func(from, to, wantFrom, wantTo netip.AddrPort) {
					t.Helper()
					var packet []byte
					var network header.Network
					srcIP := tcpip.AddrFromSlice(from.Addr().AsSlice())
					dstIP := tcpip.AddrFromSlice(to.Addr().AsSlice())
					if base.Is4() {
						packet = make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
						ip := header.IPv4(packet)
						ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), Protocol: uint8(header.TCPProtocolNumber), SrcAddr: srcIP, DstAddr: dstIP})
						network = ip
					} else {
						packet = make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)
						ip := header.IPv6(packet)
						ip.Encode(&header.IPv6Fields{PayloadLength: header.TCPMinimumSize, TransportProtocol: header.TCPProtocolNumber, SrcAddr: srcIP, DstAddr: dstIP})
						network = ip
					}
					tcp := header.TCP(network.Payload())
					tcp.Encode(&header.TCPFields{SrcPort: from.Port(), DstPort: to.Port(), DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagAck})
					tun.deliverPacket(nil, packet)
					n, err := unix.Read(fds[1], packet)
					if err != nil || n != len(packet) {
						t.Fatalf("forwarded %d bytes, %v", n, err)
					}
					if network.SourceAddress() != tcpip.AddrFromSlice(wantFrom.Addr().AsSlice()) || network.DestinationAddress() != tcpip.AddrFromSlice(wantTo.Addr().AsSlice()) || tcp.SourcePort() != wantFrom.Port() || tcp.DestinationPort() != wantTo.Port() {
						t.Fatalf("incorrect translation to %s -> %s", wantFrom, wantTo)
					}
				}
				for cycle := 0; cycle < 5; cycle++ {
					time.Sleep(240 * time.Second)
					checkPacket(accepted, translated, dst, src)
					// Drop one probe after translation; simulate the longest allowed retry.
					if cycle == 1 {
						time.Sleep(120 * time.Second)
						checkPacket(accepted, translated, dst, src)
					}
					checkPacket(src, dst, translated, accepted)
				}
				// Missing all queued probes for an entire timeout can expire the mapping.
				time.Sleep(600 * time.Second)
				synctest.Wait()
				if _, ok := f.tcpNAT.LookupInverse(port); ok {
					t.Fatal("stale mapping survived cleanup")
				}
			})
		})
	}
}
