package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"
)

//go:embed migrations
var migrations embed.FS

// database lets the same queries run on SQLite and Postgres: they are written
// with ? placeholders, in the SQL both understand.
type database struct {
	*sql.DB
	postgres bool
}

var postgresDSN = regexp.MustCompile(`^(?i:postgres(ql)?://)|(^|\s)(host|dbname)=\S`)

// Open connects to the database and migrates it. A postgres:// URL or a
// key=value connection string selects Postgres; anything else is the path of
// a SQLite database, created if needed. Webhooks left running by a previous
// process are marked as failed.
func Open(dsn string) (*Store, error) {
	var db *database
	var err error
	if postgresDSN.MatchString(dsn) {
		db, err = openPostgres(dsn)
	} else {
		db, err = openSQLite(dsn)
	}
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := db.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	if _, err := db.ExecContext(context.Background(), `UPDATE webhooks SET running = FALSE, status = ?, error = ? WHERE running = TRUE`,
		string(StatusFail), "hookmux stopped before all actions finished; some may have completed"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("update interrupted webhooks: %w", err)
	}
	return &Store{db: db}, nil
}

func openPostgres(dsn string) (*database, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	return &database{DB: db, postgres: true}, nil
}

func openSQLite(path string) (*database, error) {
	// SQLite would create the file world-readable, and headers carry secrets.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	escaped := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	db, err := sql.Open("sqlite", "file:"+escaped+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	// One connection avoids SQLITE_BUSY between concurrent writers.
	db.SetMaxOpenConns(1)
	return &database{DB: db}, nil
}

func (d *database) migrate() error {
	dialect, dir := goose.DialectSQLite3, "migrations/sqlite"
	if d.postgres {
		dialect, dir = goose.DialectPostgres, "migrations/postgres"
	}
	files, err := fs.Sub(migrations, dir)
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(dialect, d.DB, files)
	if err != nil {
		return err
	}
	_, err = provider.Up(context.Background())
	return err
}

// rebind turns ? placeholders into the $n form Postgres needs.
func (d *database) rebind(query string) string {
	if !d.postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, c := range query {
		if c != '?' {
			b.WriteRune(c)
			continue
		}
		n++
		b.WriteString("$" + strconv.Itoa(n))
	}
	return b.String()
}

func (d *database) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return d.DB.ExecContext(ctx, d.rebind(query), args...)
}

func (d *database) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return d.DB.QueryContext(ctx, d.rebind(query), args...)
}

func (d *database) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return d.DB.QueryRowContext(ctx, d.rebind(query), args...)
}
