// Package store keeps received webhooks, and what was done with them, in SQLite or Postgres.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type Status string

const (
	// StatusSuccess means a route matched and all its actions succeeded.
	StatusSuccess Status = "success"
	// StatusFail means a route matched and at least one action failed.
	StatusFail Status = "fail"
	// StatusUnknown means no route matched.
	StatusUnknown Status = "unknown"
)

var (
	ErrNotFound = errors.New("webhook not found")
	ErrRunning  = errors.New("webhook is still being processed")
)

// Webhook is a received request. Status and Routes describe the latest attempt.
type Webhook struct {
	ID         int64
	ReceivedAt time.Time
	Method     string
	URI        string
	Host       string
	Remote     string
	Headers    http.Header
	Body       []byte

	Status  Status // empty until the first attempt finishes
	Routes  []string
	Attempt int
	Running bool
	Error   string
}

const (
	KindForward = "forward"
	KindExec    = "exec"
)

// Delivery is the outcome of one action. For an exec action the request body
// is the command's stdin, the response body its combined output and the
// response status its exit code.
type Delivery struct {
	Attempt           int
	Route             string
	Kind              string
	Method            string
	Target            string
	RequestHeaders    http.Header
	RequestBody       []byte
	ResponseStatus    int
	ResponseHeaders   http.Header
	ResponseBody      []byte
	ResponseTruncated bool
	Error             string
	StartedAt         time.Time
	Duration          time.Duration
}

// Failed reports whether the action did not succeed.
func (d Delivery) Failed() bool { return d.Error != "" }

type Store struct {
	db *database
}

func (s *Store) Close() error { return s.db.Close() }

// Add stores a newly received webhook as running its first attempt.
func (s *Store) Add(ctx context.Context, w Webhook) (int64, error) {
	headers, err := json.Marshal(w.Headers)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRowContext(ctx,
		`INSERT INTO webhooks (received_at, method, uri, host, remote, headers, body) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		w.ReceivedAt.UnixNano(), w.Method, text(w.URI), text(w.Host), w.Remote, string(headers), w.Body).Scan(&id)
	return id, err
}

// Retry starts another attempt at a webhook and returns it.
func (s *Store) Retry(ctx context.Context, id int64) (Webhook, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE webhooks SET running = TRUE, attempt = attempt + 1 WHERE id = ? AND running = FALSE`, id)
	if err != nil {
		return Webhook{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Webhook{}, err
	}
	w, err := s.Get(ctx, id)
	if err == nil && n == 0 {
		err = ErrRunning
	}
	return w, err
}

// Finish stores the outcome of a webhook's current attempt.
func (s *Store) Finish(ctx context.Context, id int64, attempt int, status Status, routes []string, deliveries []Delivery) error {
	if routes == nil {
		routes = []string{}
	}
	names, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, d := range deliveries {
		reqHeaders, err := json.Marshal(d.RequestHeaders)
		if err != nil {
			return err
		}
		respHeaders, err := json.Marshal(d.ResponseHeaders)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.db.rebind(`INSERT INTO deliveries
			(webhook_id, attempt, route, kind, method, target, request_headers, request_body,
			 response_status, response_headers, response_body, response_truncated, error, started_at, duration)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			id, attempt, d.Route, d.Kind, d.Method, text(d.Target), string(reqHeaders), d.RequestBody,
			d.ResponseStatus, string(respHeaders), d.ResponseBody, d.ResponseTruncated, text(d.Error),
			d.StartedAt.UnixNano(), int64(d.Duration)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.db.rebind(`UPDATE webhooks SET running = FALSE, status = ?, routes = ?, error = '' WHERE id = ?`),
		string(status), string(names), id); err != nil {
		return err
	}
	return tx.Commit()
}

// maxListedBody keeps large bodies from being loaded for every row of a list.
const maxListedBody = 256 * 1024

const summaryColumns = `id, received_at, method, uri, host, remote, status, routes, attempt, running, error`

func scanWebhook(scan func(...any) error, extra ...any) (Webhook, error) {
	var w Webhook
	var received int64
	var routes string
	dest := []any{&w.ID, &received, &w.Method, &w.URI, &w.Host, &w.Remote, &w.Status, &routes, &w.Attempt, &w.Running, &w.Error}
	if err := scan(append(dest, extra...)...); err != nil {
		return w, err
	}
	w.ReceivedAt = time.Unix(0, received)
	return w, json.Unmarshal([]byte(routes), &w.Routes)
}

// Get returns a webhook including its headers and body.
func (s *Store) Get(ctx context.Context, id int64) (Webhook, error) {
	var headers string
	var body []byte
	row := s.db.QueryRowContext(ctx, `SELECT `+summaryColumns+`, headers, body FROM webhooks WHERE id = ?`, id)
	w, err := scanWebhook(row.Scan, &headers, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	if err != nil {
		return w, err
	}
	w.Body = body
	return w, json.Unmarshal([]byte(headers), &w.Headers)
}

// List returns processed webhooks, newest first. Bodies larger than
// maxListedBody are omitted.
// An empty status lists all; before, if positive, limits the list to lower IDs.
func (s *Store) List(ctx context.Context, status Status, before int64, limit int) ([]Webhook, error) {
	query := `SELECT ` + summaryColumns + `, headers, CASE WHEN length(body) <= ? THEN body END FROM webhooks WHERE status != ''`
	args := []any{maxListedBody}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, string(status))
	}
	if before > 0 {
		query += ` AND id < ?`
		args = append(args, before)
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Webhook
	for rows.Next() {
		var headers string
		var body []byte
		w, err := scanWebhook(rows.Scan, &headers, &body)
		if err != nil {
			return nil, err
		}
		w.Body = body
		if err := json.Unmarshal([]byte(headers), &w.Headers); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Deliveries returns a webhook's deliveries, latest attempt first.
func (s *Store) Deliveries(ctx context.Context, id int64) ([]Delivery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT attempt, route, kind, method, target, request_headers, request_body,
		response_status, response_headers, response_body, response_truncated, error, started_at, duration
		FROM deliveries WHERE webhook_id = ? ORDER BY attempt DESC, id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		var reqHeaders, respHeaders string
		var started, duration int64
		if err := rows.Scan(&d.Attempt, &d.Route, &d.Kind, &d.Method, &d.Target, &reqHeaders, &d.RequestBody,
			&d.ResponseStatus, &respHeaders, &d.ResponseBody, &d.ResponseTruncated, &d.Error, &started, &duration); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(reqHeaders), &d.RequestHeaders), json.Unmarshal([]byte(respHeaders), &d.ResponseHeaders)); err != nil {
			return nil, err
		}
		d.StartedAt, d.Duration = time.Unix(0, started), time.Duration(duration)
		out = append(out, d)
	}
	return out, rows.Err()
}

// Prune deletes webhooks received before the cutoff.
func (s *Store) Prune(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhooks WHERE received_at < ? AND running = FALSE`, cutoff.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// text makes a string safe for Postgres, which only accepts valid UTF-8
// without NULs.
func text(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}
