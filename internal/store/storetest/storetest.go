// Package storetest provides databases for tests: SQLite by default, or
// Postgres when POSTGRES_TEST_DSN is set to a postgres:// URL.
package storetest

import (
	"crypto/rand"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/greboid/hookmux/internal/store"
)

// DSN returns the location of an empty database private to the test.
func DSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("POSTGRES_TEST_DSN")
	if base == "" {
		return filepath.Join(t.TempDir(), "test.db")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse POSTGRES_TEST_DSN: %v", err)
	}
	db, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("open Postgres: %v", err)
	}
	schema := "hookmux_test_" + strings.ToLower(rand.Text())
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		_ = db.Close()
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// Open returns a store private to the test.
func Open(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(DSN(t))
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}
