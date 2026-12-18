//go:build bunker_mesh && (darwin || linux)

package main

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"time"

	"bunker.local/node/internal/p2p"
)

// Deliver a fixed two-phase test over a private UART. Each side uses a
// connected loopback UDP socket restricted to its own host's QUIC listener.
// There is only one loopback TCP connection per side, used for the fallback.
func relay(ctx context.Context, in <-chan packet, h *p2p.Host, remote ed25519.PublicKey) string {
	udpTarget, tcpTarget := targets(h)
	if !udpTarget.IsValid() || !tcpTarget.IsValid() {
		return "listener"
	}
	local := netip.AddrPortFrom(loop, 0)
	udp, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(local), net.UDPAddrFromAddrPort(udpTarget))
	if err != nil {
		return "udp"
	}
	defer udp.Close()
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port
	deadline := time.Now().Add(20 * time.Second)
	if udp.SetDeadline(deadline) != nil {
		return "udp-deadline"
	}
	outgoing := make(chan packet, 16)
	go packets(ctx, udp, 'U', outgoing)
	result := make(chan string, 1)
	accepted := make(chan *net.TCPConn)
	var tcp *net.TCPConn
	defer func() {
		if tcp != nil {
			_ = tcp.Close()
		}
	}()
	var ready, drop, done bool
	var dropped int
	if guest && !send('R', nil) {
		return "ready"
	}
	for i := 0; i < 384; i++ {
		select {
		case <-ctx.Done():
			return "deadline"
		case conn := <-accepted:
			if guest || conn == nil || tcp != nil {
				return "accept"
			}
			tcp = conn
			if tcp.SetDeadline(deadline) != nil {
				return "tcp-deadline"
			}
			go packets(ctx, tcp, 'T', outgoing)
		case p := <-outgoing:
			if drop && p.kind == 'U' {
				if len(p.data) >= 1200 {
					dropped++
				}
				continue
			}
			if !send(p.kind, p.data) {
				return "serial-write"
			}
		case p, ok := <-in:
			if !ok {
				return "serial-read"
			}
			switch p.kind {
			case 'R':
				if guest || ready || len(p.data) != 0 {
					return "unexpected-ready"
				}
				ready = true
				go dial(ctx, h, remote, udpPort, 0, result)
			case 'U':
				if len(p.data) == 0 {
					return "udp-empty"
				}
				if !drop {
					if n, err := udp.Write(p.data); err != nil || n != len(p.data) {
						return "udp-write"
					}
				}
			case 'T':
				if guest && tcp == nil {
					tcp, err = net.DialTCP("tcp4", net.TCPAddrFromAddrPort(local), net.TCPAddrFromAddrPort(tcpTarget))
					if err != nil || tcp.SetDeadline(deadline) != nil {
						return "tcp-connect"
					}
					go packets(ctx, tcp, 'T', outgoing)
				}
				if tcp == nil || len(p.data) == 0 {
					return "unexpected-tcp"
				}
				if n, err := tcp.Write(p.data); err != nil || n != len(p.data) {
					return "tcp-write"
				}
			case 'F':
				if !guest || len(p.data) != 0 || h.Stats().Received != 2 || tcp == nil {
					return "guest-count"
				}
				return ""
			case 'V':
				if guest || !done || h.Stats().Sent != 2 {
					return "host-count"
				}
				return ""
			default:
				return "unexpected-frame"
			}
		case via := <-result:
			if !drop {
				if guest || via != "quic-v1" || h.Disconnect(remote) != nil {
					return "quic-probe"
				}
				drop = true
				// The next probe sees UDP loss and the one TCP listener.
				listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(local))
				if err != nil {
					return "tcp-listen"
				}
				defer listener.Close()
				if listener.SetDeadline(deadline) != nil {
					return "listen-deadline"
				}
				go func() {
					conn, _ := listener.AcceptTCP()
					_ = listener.Close()
					select {
					case accepted <- conn:
					case <-ctx.Done():
						if conn != nil {
							_ = conn.Close()
						}
					}
				}()
				go dial(ctx, h, remote, udpPort, listener.Addr().(*net.TCPAddr).Port, result)
			} else {
				if via != "tcp" || dropped == 0 || tcp == nil {
					return "tcp-probe"
				}
				done = true
				if !send('F', nil) {
					return "finish"
				}
			}
		}
	}
	return "frame-budget"
}
