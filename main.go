package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/csmith/envflag/v2"
	"github.com/csmith/middleware"
	"github.com/csmith/slogflags"

	"github.com/greboid/hookmux/internal/admin"
	"github.com/greboid/hookmux/internal/routes"
	"github.com/greboid/hookmux/internal/server"
	"github.com/greboid/hookmux/internal/store"
)

var (
	listenAddress = flag.String("listen", ":8080", "Address to listen for incoming webhooks on.")
	routesPath    = flag.String("config", "config.yml", "Path to the YAML file describing the webhook routes.")
	actionTimeout = flag.Duration("timeout", 30*time.Second, "Maximum time allowed for each forward or exec action.")
	maxBodyBytes  = flag.Int64("max-body", 10*1024*1024, "Maximum size in bytes of an accepted webhook body.")
	databasePath  = flag.String("database", "hookmux.db", "Database of received webhooks: a SQLite file path or a postgres:// URL.")
	retention     = flag.Duration("retention", 30*24*time.Hour, "How long to keep received webhooks; 0 keeps them forever.")

	publicURL        = flag.String("public-url", "", "URL browsers reach hookmux at, without a path; required for the admin UI.")
	oidcIssuer       = flag.String("oidc-issuer", "", "OIDC issuer URL; enables the admin UI at /admin.")
	oidcClientID     = flag.String("oidc-client-id", "", "OIDC client ID.")
	oidcClientSecret = flag.String("oidc-client-secret", "", "OIDC client secret; empty for a public client.")
	oidcAllowedGroup = flag.String("oidc-allowed-group", "", "OIDC group whose members may use the admin UI.")
)

func main() {
	envflag.Parse()
	slogflags.Logger(
		slogflags.WithSetDefault(true),
		slogflags.WithOldLogLevel(slog.LevelWarn),
	)

	if err := run(); err != nil {
		slog.Error("hookmux exited with an error", "error", err)
		os.Exit(1)
	}
}

//go:embed static/landing.html
var landingPage string

//go:embed static/favicon.svg
var favicon []byte

func newHandler(routeSet *routes.Set, dispatcher *server.Dispatcher, st *store.Store, auth *admin.Auth, maxBody int64) http.Handler {
	webhooks := server.NewWebhook(routeSet, dispatcher, st, maxBody)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(landingPage))
	})
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(favicon)
	})
	if auth != nil {
		ui := admin.Handler(st, webhooks, auth)
		// Other POSTs under /admin are still webhooks.
		for _, pattern := range []string{"GET /admin", "GET /admin/", "POST /admin/logout", "POST /admin/webhooks/{id}/retry"} {
			mux.Handle(pattern, ui)
		}
	}
	mux.Handle("/", webhooks)

	return middleware.Chain(middleware.WithMiddleware(
		middleware.Recover(middleware.WithPanicLogger(func(r *http.Request, err any) {
			slog.Error("Recovered from panic handling request",
				"method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr, "panic", err)
		})),
		middleware.StripTrailingSlashes(),
		middleware.ObserveRequests(middleware.WithRequestObserver(func(r *http.Request, res middleware.RequestResult) {
			slog.Debug("Handled request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", res.StatusCode,
				"bytes", res.BytesWritten,
				"duration", res.Duration,
				"remote", r.RemoteAddr,
				"user_agent", r.UserAgent(),
			)
		})),
		middleware.RealAddress(),
	))(mux)
}

// adminAuth returns nil when no OIDC login is configured.
func adminAuth() (*admin.Auth, error) {
	if *oidcIssuer == "" && *oidcClientID == "" && *oidcClientSecret == "" && *oidcAllowedGroup == "" {
		return nil, nil
	}
	return admin.NewAuth(admin.AuthConfig{
		Issuer:       *oidcIssuer,
		ClientID:     *oidcClientID,
		ClientSecret: *oidcClientSecret,
		AllowedGroup: *oidcAllowedGroup,
		PublicURL:    *publicURL,
	})
}

func prune(ctx context.Context, st *store.Store, retention time.Duration) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if n, err := st.Prune(ctx, time.Now().Add(-retention)); err != nil && ctx.Err() == nil {
			slog.Error("Unable to delete old webhooks", "error", err)
		} else if n > 0 {
			slog.Info("Deleted old webhooks", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func run() error {
	routeSet, err := routes.Load(*routesPath)
	if err != nil {
		return err
	}
	slog.Info("Loaded routing configuration", "path", *routesPath, "routes", routeSet.Len())

	dispatcher := server.NewDispatcher(*actionTimeout, nil)

	auth, err := adminAuth()
	if err != nil {
		return err
	}
	if auth == nil {
		slog.Info("Admin UI disabled: no OIDC login is configured")
	}

	st, err := store.Open(*databasePath)
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil {
			slog.Error("Error while closing database", "error", err)
		}
	}()
	handler := newHandler(routeSet, dispatcher, st, auth, *maxBodyBytes)

	srv := &http.Server{
		Addr:              *listenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *retention > 0 {
		go prune(ctx, st, *retention)
	}

	serverErr := make(chan error, 1)
	go func() {
		slog.Info("Listening for webhooks", "address", *listenAddress, "endpoint", "/")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		slog.Info("Shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), *actionTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("Error while shutting down HTTP server", "error", err)
	}
	if err := dispatcher.Shutdown(shutdownCtx); err != nil {
		slog.Warn("Timed out waiting for in-flight actions to finish", "error", err)
	}
	slog.Info("Shutdown complete")
	return nil
}
