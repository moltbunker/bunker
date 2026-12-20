package gateway

import (
	"context"
	"net"

	"bunker.local/node/internal/tor"
)

// ServeOfflineTor registers the same bounded browser reader with a private,
// network-disabled Tor process. Only this process selects the local target.
func ServeOfflineTor(ctx context.Context, query func(context.Context, string, string) (string, error), announce func(string, uint32) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	return tor.Offline(ctx, port, func(session context.Context, host string) error {
		return serveBrowser(session, l, host, query, func(url string) error {
			return announce(url, uint32(port))
		})
	})
}
