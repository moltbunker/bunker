//go:build (darwin && cgo) || linux

package replicastore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/hashicorp/raft"
)

// The Raft port belongs only to the voters. Never trust an API client
// certificate on this listener. Each caller also needs the IP SAN for its
// configured source address, and each dial verifies the destination IP.
type streams struct {
	net.Listener
	config   *tls.Config
	targets  map[string]bool
	sources  map[string]bool
	stop     context.CancelFunc
	ctx      context.Context
	incoming chan struct{}
}

func listen(ctx context.Context, cfg Config) (*streams, error) {
	tc := cfg.TLS
	if tc == nil || tc.InsecureSkipVerify || tc.ClientCAs == nil || tc.RootCAs == nil || len(tc.Certificates) != 1 || len(tc.Certificates[0].Certificate) == 0 || tc.Certificates[0].PrivateKey == nil {
		return nil, ErrConfig
	}
	leaf, err := x509.ParseCertificate(tc.Certificates[0].Certificate[0])
	host, _, _ := net.SplitHostPort(cfg.Bind)
	if err != nil || leaf.VerifyHostname(host) != nil {
		return nil, ErrConfig
	}
	private := &tls.Config{
		NextProtos:   []string{"bunker-raft-v1-" + hex.EncodeToString(cfg.Scope[:])},
		Certificates: tc.Certificates, RootCAs: tc.RootCAs, ClientCAs: tc.ClientCAs,
		VerifyPeerCertificate: tc.VerifyPeerCertificate,
		ClientAuth:            tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	private.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.NegotiatedProtocol != private.NextProtos[0] {
			return ErrConfig
		}
		if tc.VerifyConnection != nil {
			return tc.VerifyConnection(cs)
		}
		return nil
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Bind)
	if err != nil {
		return nil, ErrUnavailable
	}
	c, cancel := context.WithCancel(context.Background())
	s := &streams{Listener: l, config: private, targets: make(map[string]bool), sources: make(map[string]bool), ctx: c, stop: cancel, incoming: make(chan struct{}, 32)}
	for name, address := range cfg.Peers {
		if name != cfg.ID {
			s.targets[address] = true
			s.sources[netip.MustParseAddrPort(address).Addr().String()] = true
		}
	}
	return s, nil
}

func (s *streams) Close() error {
	s.stop()
	return s.Listener.Close()
}

func (s *streams) Dial(addr raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	if !s.targets[string(addr)] {
		return nil, ErrConfig
	}
	host, _, _ := net.SplitHostPort(string(addr))
	tc := s.config.Clone()
	tc.ServerName = host
	src := &net.TCPAddr{IP: s.Addr().(*net.TCPAddr).IP}
	d := tls.Dialer{Config: tc, NetDialer: &net.Dialer{LocalAddr: src, Timeout: timeout}}
	conn, err := d.DialContext(s.ctx, "tcp", string(addr))
	if err != nil {
		return nil, err
	}
	return s.track(conn.(*tls.Conn), false), nil
}

func (s *streams) Accept() (net.Conn, error) {
	for {
		conn, err := s.Listener.Accept()
		if err != nil {
			return nil, err
		}
		remote, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if !s.sources[remote] {
			_ = conn.Close()
			continue
		}
		select {
		case s.incoming <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		tc := s.config.Clone()
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].VerifyHostname(remote) != nil {
				return ErrConfig
			}
			if check := s.config.VerifyConnection; check != nil {
				return check(cs)
			}
			return nil
		}
		// Raft assigns a goroutine per incoming stream. Let TLS perform its
		// handshake on first read there so an idle socket cannot block elections.
		return s.track(tls.Server(conn, tc), true), nil
	}
}

// A snapshot can outlive the usual RPC timeout by several orders of
// magnitude. Interrupt even an in-use outgoing connection on shutdown,
// without waiting for a blocked TLS write or a peer's final response.
func (s *streams) track(conn *tls.Conn, incoming bool) net.Conn {
	stop := context.AfterFunc(s.ctx, func() { _ = conn.NetConn().Close() })
	return &peerStream{Conn: conn, incoming: incoming, release: sync.OnceFunc(func() {
		stop()
		if incoming {
			<-s.incoming
		}
	})}
}

type peerStream struct {
	net.Conn
	incoming bool
	release  func()
}

func (c *peerStream) Read(b []byte) (int, error) {
	if c.incoming {
		if err := c.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(b)
}

func (c *peerStream) Write(b []byte) (int, error) {
	// A large snapshot restore may take longer than the read deadline.
	if c.incoming {
		if err := c.SetWriteDeadline(time.Now().Add(20 * time.Second)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(b)
}

func (c *peerStream) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
