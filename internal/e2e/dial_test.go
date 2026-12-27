package e2e

import (
	"context"
	"net"
)

// loopback connects every name to 127.0.0.1, as browsers do for *.localhost.
func loopback(port string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
}
