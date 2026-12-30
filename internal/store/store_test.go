package store_test

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/greboid/hookmux/internal/store"
	"github.com/greboid/hookmux/internal/store/storetest"
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func add(t *testing.T, s *Store, received time.Time) int64 {
	t.Helper()
	id, err := s.Add(t.Context(), Webhook{ReceivedAt: received, Method: "POST", URI: "/x?y=1", Host: "h", Remote: "1.2.3.4:5",
		Headers: http.Header{"X-A": {"1", "2"}}, Body: []byte{0xff, 0}})
	if err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	return id
}

func TestRoundTrip(t *testing.T) {
	path := storetest.DSN(t)
	s := open(t, path)
	now := time.Now()
	id := add(t, s, now)
	if list, err := s.List(t.Context(), "", 0, 10); err != nil || len(list) != 0 {
		t.Errorf("unprocessed webhook listed: %v, %v", list, err)
	}
	if _, err := s.Retry(t.Context(), id); !errors.Is(err, ErrRunning) {
		t.Errorf("Retry() of a running webhook = %v; want ErrRunning", err)
	}
	want := Delivery{Route: "r", Kind: KindForward, Method: "PUT", Target: "http://t", RequestHeaders: http.Header{"X-B": {"b"}},
		RequestBody: []byte("out"), ResponseStatus: 500, ResponseHeaders: http.Header{"X-C": {"c"}}, ResponseBody: []byte("no"),
		ResponseTruncated: true, Error: "bad\xff\x00", StartedAt: now, Duration: time.Second}
	if err := s.Finish(t.Context(), id, 1, StatusFail, []string{"r"}, []Delivery{want}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	s = open(t, path)
	w, err := s.Get(t.Context(), id)
	if err != nil || w.Status != StatusFail || w.Running || w.Error != "" || string(w.Body) != "\xff\x00" ||
		len(w.Headers["X-A"]) != 2 || len(w.Routes) != 1 || !w.ReceivedAt.Equal(now) {
		t.Errorf("Get() = %+v, %v", w, err)
	}
	ds, err := s.Deliveries(t.Context(), id)
	if err != nil || len(ds) != 1 {
		t.Fatalf("Deliveries() = %v, %v", ds, err)
	}
	d := ds[0]
	if d.Attempt != 1 || d.Method != "PUT" || d.RequestHeaders.Get("X-B") != "b" || string(d.RequestBody) != "out" || d.ResponseStatus != 500 ||
		d.ResponseHeaders.Get("X-C") != "c" || string(d.ResponseBody) != "no" || !d.ResponseTruncated || !d.Failed() || d.Duration != time.Second {
		t.Errorf("delivery = %+v", d)
	}
}

func TestListOmitsLargeBodies(t *testing.T) {
	s := open(t, storetest.DSN(t))
	for _, size := range []int{10, 1024 * 1024} {
		id, err := s.Add(t.Context(), Webhook{ReceivedAt: time.Now(), Headers: http.Header{"X-A": {"1"}}, Body: make([]byte, size)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(t.Context(), id, 1, StatusUnknown, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.List(t.Context(), StatusUnknown, 0, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("List() = %v, %v", list, err)
	}
	if len(list[0].Body) != 0 || len(list[1].Body) != 10 || list[0].Headers.Get("X-A") != "1" {
		t.Errorf("List() bodies are %d and %d bytes, headers %v", len(list[0].Body), len(list[1].Body), list[0].Headers)
	}
}

func TestInterruptedWebhookFails(t *testing.T) {
	path := storetest.DSN(t)
	s := open(t, path)
	id := add(t, s, time.Now())
	_ = s.Close()
	s = open(t, path)
	if w, err := s.Get(t.Context(), id); err != nil || w.Running || w.Status != StatusFail || w.Error == "" {
		t.Errorf("Get() = %+v, %v; want an interrupted failure", w, err)
	}
	if _, err := s.Retry(t.Context(), id); err != nil {
		t.Errorf("Retry() error = %v", err)
	}
}

func TestPrune(t *testing.T) {
	s := open(t, storetest.DSN(t))
	old, recent := add(t, s, time.Now().Add(-2*time.Hour)), add(t, s, time.Now())
	for _, id := range []int64{old, recent} {
		if err := s.Finish(t.Context(), id, 1, StatusSuccess, nil, []Delivery{{Kind: KindExec}}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.Prune(t.Context(), time.Now().Add(-time.Hour)); err != nil || n != 1 {
		t.Fatalf("Prune() = %d, %v; want 1", n, err)
	}
	if _, err := s.Get(t.Context(), old); !errors.Is(err, ErrNotFound) {
		t.Errorf("old webhook: %v; want ErrNotFound", err)
	}
	if ds, _ := s.Deliveries(t.Context(), old); len(ds) != 0 {
		t.Error("deliveries of a deleted webhook remain")
	}
	if _, err := s.Get(t.Context(), recent); err != nil {
		t.Errorf("recent webhook: %v", err)
	}
}

func TestSQLiteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "odd ?#%41.db")
	s := open(t, path)
	add(t, s, time.Now())
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Errorf("database file = %v, %d bytes; want mode 0600 and contents", info.Mode(), info.Size())
	}
}
