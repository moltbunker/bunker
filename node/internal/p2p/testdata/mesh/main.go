//go:build bunker_mesh && (darwin || linux)

// One-shot interoperability fixture. Only the two fresh local peers can be
// endpoints. The wire format cannot name a destination or initiate a dial.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/profile"
)

const (
	guest    = runtime.GOOS == "linux"
	prefix   = "BUNKER_PAIR1:"
	maxFrame = 2048
)

var loop = netip.MustParseAddr("127.0.0.1")

type packet struct {
	kind byte
	data []byte
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--private-mesh" || os.Geteuid() == 0 {
		os.Exit(1)
	}
	if guest {
		marker, err := os.ReadFile("/bunker-test-only")
		if err != nil || string(marker) != "bunker-vm-smoke-v1" || os.Getppid() != 1 || os.Geteuid() != 1000 {
			os.Exit(1)
		}
	} else {
		for _, f := range []*os.File{os.Stdin, os.Stdout} {
			info, err := f.Stat()
			if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
				os.Exit(1)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	stage := exercise(ctx)
	cancel()
	if stage != "" {
		fmt.Fprintln(os.Stderr, "MESH_FAILED", stage)
		os.Exit(1)
	}
}

func send(kind byte, p []byte) bool {
	if len(p) > maxFrame {
		return false
	}
	_, err := fmt.Fprintf(os.Stdout, "%s%c%s\n", prefix, kind, base64.RawStdEncoding.EncodeToString(p))
	return err == nil
}

func receive(ctx context.Context, in chan<- packet) {
	defer close(in)
	reader := bufio.NewScanner(io.LimitReader(os.Stdin, 256<<10))
	reader.Buffer(make([]byte, 4096), 4096)
	for count := 0; count < 256 && reader.Scan(); count++ {
		line := reader.Text()
		var p packet
		switch {
		case !guest && line == "BUNKER_MESH_CLEAN":
			p.kind = 'V'
		case strings.HasPrefix(line, prefix) && len(line) > len(prefix):
			p.kind = line[len(prefix)]
			body, err := base64.RawStdEncoding.Strict().DecodeString(line[len(prefix)+1:])
			if err != nil || len(body) > maxFrame {
				return
			}
			p.data = body
		case line == "" || (!guest && count < 8 && !strings.Contains(line, "MESH_FAIL")):
			continue
		default:
			return
		}
		select {
		case in <- p:
		case <-ctx.Done():
			return
		}
	}
}

func exercise(ctx context.Context) string {
	dir, err := os.MkdirTemp("", "fixture-")
	if err != nil {
		return "profile"
	}
	// Both temporary roots belong to the runner. The Linux initramfs is
	// discarded on reboot. No user-supplied profile path is accepted.
	lock, err := profile.Open(filepath.Join(dir, "transport"))
	if err != nil {
		return "profile-lock"
	}
	defer lock.Close()
	id, err := peer.LoadOrCreate(lock.Dir())
	if err != nil {
		return "identity"
	}
	defer id.Close()
	in := make(chan packet, 8)
	go receive(ctx, in)
	if guest && !send('G', id.Public()) {
		return "guest-pin"
	}
	var remote ed25519.PublicKey
	select {
	case pin := <-in:
		if len(pin.data) != 32 || (guest && pin.kind != 'H') || (!guest && pin.kind != 'G') {
			return "pin"
		}
		remote = pin.data
	case <-ctx.Done():
		return "pin-timeout"
	}
	if !guest && !send('H', id.Public()) {
		return "host-pin"
	}
	h, err := p2p.Start(ctx, id, p2p.Config{Enabled: true, Network: "mesh-fixture-v1",
		Listen:  []string{"/ip4/127.0.0.1/udp/0/quic-v1", "/ip4/127.0.0.1/tcp/0"},
		Invited: []ed25519.PublicKey{remote}})
	if err != nil {
		return "bind"
	}
	defer h.Close()
	stage := relay(ctx, in, h, remote)
	if err := h.Close(); err != nil || h.Stats().Connections != 0 || h.Stats().Enabled {
		return "shutdown"
	}
	return stage
}

// Extract only the locally generated listener ports. No serial message can
// choose the target, family, transport, destination address or port.
func targets(h *p2p.Host) (udp, tcp netip.AddrPort) {
	for _, a := range h.Contact().Addrs {
		parts := strings.Split(a, "/")
		if len(parts) < 5 || parts[1] != "ip4" || parts[2] != "127.0.0.1" {
			continue
		}
		port, err := strconv.ParseUint(parts[4], 10, 16)
		if err != nil || port == 0 {
			continue
		}
		addr := netip.AddrPortFrom(loop, uint16(port))
		switch parts[3] {
		case "udp":
			udp = addr
		case "tcp":
			tcp = addr
		}
	}
	return
}

func packets(ctx context.Context, r io.Reader, kind byte, out chan<- packet) {
	for count := 0; count < 128; count++ {
		buffer := make([]byte, maxFrame+1)
		if kind == 'T' {
			buffer = buffer[:1024]
		}
		n, err := r.Read(buffer)
		if n > maxFrame {
			return
		}
		if n > 0 {
			select {
			case out <- packet{kind, buffer[:n]}:
			case <-ctx.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func dial(ctx context.Context, h *p2p.Host, remote ed25519.PublicKey, udp, tcp int, result chan<- string) {
	addrs := []string{fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", udp)}
	if tcp > 0 {
		addrs = append(addrs, fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", tcp))
	}
	transport, err := h.Probe(ctx, p2p.Contact{PublicKey: remote, Addrs: addrs})
	if err != nil {
		transport = "failed"
	}
	select {
	case result <- transport:
	case <-ctx.Done():
	}
}
