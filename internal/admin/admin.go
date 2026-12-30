package admin

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/csmith/middleware"

	"github.com/greboid/hookmux/internal/store"
)

const pageSize = 50

//go:embed templates.html
var templateSource string

//go:embed style.css
var stylesheet []byte

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"body":     formatBody,
	"headers":  formatHeaders,
	"routes":   formatRoutes,
	"summary":  summarise,
	"time":     func(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05 MST") },
	"duration": func(d time.Duration) string { return d.Round(time.Millisecond).String() },
}).Parse(templateSource))

var statuses = []store.Status{store.StatusSuccess, store.StatusFail, store.StatusUnknown}

// Retrier runs a stored webhook through the routes again.
type Retrier interface {
	Retry(ctx context.Context, id int64) error
}

type admin struct {
	store   *store.Store
	retrier Retrier
}

// Handler serves the admin UI under /admin.
func Handler(st *store.Store, retrier Retrier, auth *Auth) http.Handler {
	a := &admin{store: st, retrier: retrier}
	mux := http.NewServeMux()
	auth.register(mux)
	mux.HandleFunc("GET /admin/style.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(stylesheet)
	})
	mux.Handle("GET /admin", auth.require(a.list))
	mux.Handle("GET /admin/webhooks/{id}", auth.require(a.show))
	mux.Handle("POST /admin/webhooks/{id}/retry", auth.require(a.retry))
	return middleware.Chain(middleware.WithMiddleware(
		middleware.CrossOriginProtection(),
		middleware.Headers(
			middleware.WithHeader("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
			middleware.WithHeader("X-Content-Type-Options", "nosniff"),
			middleware.WithHeader("Referrer-Policy", "same-origin"),
		),
	))(mux)
}

func (a *admin) list(w http.ResponseWriter, r *http.Request) {
	status := store.Status(r.FormValue("status"))
	if status != "" && !slices.Contains(statuses, status) {
		http.Error(w, "unknown status", http.StatusBadRequest)
		return
	}
	var before int64
	if v := r.FormValue("before"); v != "" {
		var err error
		if before, err = strconv.ParseInt(v, 10, 64); err != nil {
			http.Error(w, "invalid page", http.StatusBadRequest)
			return
		}
	}
	webhooks, err := a.store.List(r.Context(), status, before, pageSize+1)
	if err != nil {
		fail(w, err)
		return
	}
	var older int64
	if len(webhooks) > pageSize {
		webhooks = webhooks[:pageSize]
		older = webhooks[pageSize-1].ID
	}
	render(w, "list", map[string]any{
		"User": userOf(r), "Webhooks": webhooks, "Status": status, "Statuses": statuses, "Older": older,
	})
}

func (a *admin) show(w http.ResponseWriter, r *http.Request) {
	id, err := webhookID(r)
	if err != nil {
		fail(w, err)
		return
	}
	webhook, err := a.store.Get(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	deliveries, err := a.store.Deliveries(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	render(w, "show", map[string]any{"User": userOf(r), "Webhook": webhook, "Deliveries": deliveries})
}

func (a *admin) retry(w http.ResponseWriter, r *http.Request) {
	id, err := webhookID(r)
	if err != nil {
		fail(w, err)
		return
	}
	if err := a.retrier.Retry(r.Context(), id); err != nil {
		fail(w, err)
		return
	}
	slog.Info("Webhook retried", "id", id, "user", userOf(r))
	http.Redirect(w, r, fmt.Sprintf("/admin/webhooks/%d", id), http.StatusSeeOther)
}

func webhookID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, store.ErrRunning):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		slog.Error("Admin request failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func render(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = buf.WriteTo(w)
}

// formatBody indents JSON and shows binary data as a hex dump.
func formatBody(b []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		return buf.String()
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return hex.Dump(b)
}

func formatHeaders(h http.Header) string {
	var buf strings.Builder
	_ = h.Write(&buf)
	return strings.ReplaceAll(buf.String(), "\r\n", "\n")
}

func formatRoutes(names []string) string {
	shown := slices.Clone(names)
	for i, name := range shown {
		if name == "" {
			shown[i] = "(unnamed)"
		}
	}
	return strings.Join(shown, ", ")
}
