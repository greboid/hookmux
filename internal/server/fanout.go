package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/greboid/hookmux/internal/routes"
	"github.com/greboid/hookmux/internal/store"
)

func (d *Dispatcher) fanout(ctx context.Context, m *routes.Match, i int, orig *http.Request, delivery store.Delivery) []store.Delivery {
	u, err := url.Parse(m.Route.Forward[i].URL)
	if err != nil {
		return []store.Delivery{forwardFailure(delivery, err)}
	}
	addrs, err := d.lookupIP(ctx, "ip", u.Hostname())
	if err != nil {
		return []store.Delivery{forwardFailure(delivery, fmt.Errorf("resolve fanout destination: %w", err))}
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	if len(addrs) == 0 {
		return []store.Delivery{forwardFailure(delivery, fmt.Errorf("no addresses for fanout destination %s", u.Hostname()))}
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	results := make([]store.Delivery, len(addrs))
	var wg sync.WaitGroup
	for j, ip := range addrs {
		wg.Go(func() {
			out := delivery
			endpoint := net.JoinHostPort(ip.String(), port)
			target := *u
			target.Host = endpoint
			out.Target = target.String()
			client, err := d.clientForAddress(net.JoinHostPort(u.Hostname(), port), endpoint)
			if err != nil {
				results[j] = forwardFailure(out, err)
				return
			}
			defer client.CloseIdleConnections()
			results[j] = d.doForward(ctx, client, m, i, orig, out)
		})
	}
	wg.Wait()
	return results
}

// clientForAddress preserves the configured URL for HTTP Host and TLS SNI,
// while making the transport connect directly to exactly one DNS address.
// Each address gets its own transport and connection pool.
func (d *Dispatcher) clientForAddress(host, endpoint string) (*http.Client, error) {
	transport := d.client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	original, ok := transport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("DNS fanout needs an HTTP transport")
	}
	tr := original.Clone()
	tr.Proxy = nil
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.EqualFold(addr, host) {
			return nil, fmt.Errorf("fanout redirect changed destination to %s", addr)
		}
		return dial(ctx, network, endpoint)
	}
	// Custom TLS dialers would bypass DialContext. Use the cloned transport's
	// normal TLS handshake, with the original URL's hostname.
	tr.DialTLSContext = nil
	tr.DialTLS = nil
	client := *d.client
	client.Transport = tr
	return &client, nil
}
