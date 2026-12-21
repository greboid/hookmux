package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greboid/hookmux/internal/routes"
	"github.com/greboid/hookmux/internal/store"
	"github.com/greboid/hookmux/internal/store/storetest"
)

func TestDNSFanout(t *testing.T) {
	var secondFails atomic.Bool
	secondFails.Store(true)
	received := make(chan string, 8)
	var port string
	const payload = `{"package":{"type":"container"}}`
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
		ip, _, _ := net.SplitHostPort(local)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != payload || r.Method != http.MethodPost || r.URL.RequestURI() != "/webhook?a=b" || r.Host != "example.com:"+port || r.TLS == nil || r.TLS.ServerName != "example.com" || r.Header.Get("X-Forgejo-Signature") != "original" {
			t.Errorf("received on %s: host=%s method=%s URI=%s body=%s TLS=%v signature=%s error=%v", ip, r.Host, r.Method, r.URL.RequestURI(), body, r.TLS, r.Header.Get("X-Forgejo-Signature"), err)
		}
		received <- ip
		if ip == "127.0.0.2" && secondFails.Load() {
			w.WriteHeader(http.StatusBadGateway)
		}
	})
	serve := func(ip, port string) *httptest.Server {
		t.Helper()
		l, err := net.Listen("tcp4", net.JoinHostPort(ip, port))
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(handler)
		s.Listener.Close()
		s.Listener = l
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	first := serve("127.0.0.1", "0")
	_, port, _ = net.SplitHostPort(first.Listener.Addr().String())
	serve("127.0.0.2", port)
	serve("127.0.0.3", port)

	rs, err := routes.Parse([]byte(fmt.Sprintf(`routes:
- name: registry
  forward:
  - url: https://example.com:%s/webhook?a=b
    fanout: true
`, port)))
	if err != nil {
		t.Fatal(err)
	}
	st := storetest.Open(t)
	d := NewDispatcher(5*time.Second, first.Client())
	var lookups atomic.Int32
	d.lookupIP = func(_ context.Context, network, hostname string) ([]netip.Addr, error) {
		if network != "ip" || hostname != "example.com" {
			t.Errorf("lookup %s %s", network, hostname)
		}
		ips := []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("127.0.0.1")}
		if lookups.Add(1) > 1 {
			ips = append(ips, netip.MustParseAddr("127.0.0.3"))
		}
		return ips, nil
	}
	h := NewWebhook(rs, d, st, 1024)
	req := httptest.NewRequest(http.MethodPost, "/forgejo", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forgejo-Signature", "original")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status %d", w.Code)
	}
	check := func(status store.Status, attempt, n int) {
		t.Helper()
		if err := d.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		event, err := st.Get(t.Context(), 1)
		if err != nil || event.Status != status || event.Attempt != attempt {
			t.Fatalf("event %+v: %v", event, err)
		}
		ds, err := st.Deliveries(t.Context(), 1)
		if err != nil || len(ds) != n {
			t.Fatalf("deliveries %+v: %v", ds, err)
		}
		seen := map[string]bool{}
		for _, x := range ds {
			if x.Attempt != attempt {
				continue
			}
			if seen[x.Target] {
				t.Fatalf("duplicate delivery %s", x.Target)
			}
			seen[x.Target] = true
			if string(x.RequestBody) != payload || !strings.HasPrefix(x.Target, "https://127.0.0.") {
				t.Errorf("delivery %+v", x)
			}
			want := http.StatusOK
			if attempt == 1 && strings.Contains(x.Target, "127.0.0.2:") {
				want = http.StatusBadGateway
			}
			if x.ResponseStatus != want || x.Failed() != (want >= 400) {
				t.Errorf("delivery %+v", x)
			}
		}
		if len(seen) != attempt+1 {
			t.Errorf("targets %v", seen)
		}
	}
	check(store.StatusFail, 1, 2)
	secondFails.Store(false)
	if err := h.Retry(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	check(store.StatusSuccess, 2, 5)
	if len(received) != 5 || lookups.Load() != 2 {
		t.Fatalf("received %d, lookups %d", len(received), lookups.Load())
	}
}

func TestDNSFanoutLookupFailure(t *testing.T) {
	set, err := routes.Parse([]byte(`routes:
- name: registry
  forward: [{url: 'http://example.com/webhook', fanout: true}]
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []error{errors.New("DNS failed"), nil} {
		d := NewDispatcher(time.Second, nil)
		d.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) { return nil, failure }
		st := storetest.Open(t)
		h := NewWebhook(set, d, st, 1024)
		w := post(t, h, "/", "application/json", `{}`)
		if w.Code != http.StatusAccepted {
			t.Fatalf("status %d", w.Code)
		}
		if err := d.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		event, err := st.Get(t.Context(), 1)
		if err != nil || event.Status != store.StatusFail {
			t.Fatalf("event %+v: %v", event, err)
		}
		ds, err := st.Deliveries(t.Context(), 1)
		if err != nil || len(ds) != 1 || !ds[0].Failed() || ds[0].Target != "http://example.com/webhook" {
			t.Fatalf("deliveries %+v: %v", ds, err)
		}
	}
}
