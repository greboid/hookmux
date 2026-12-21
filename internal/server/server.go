package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/greboid/hookmux/internal/routes"
	"github.com/greboid/hookmux/internal/store"
	"github.com/greboid/hookmux/internal/verify"
)

// maxStoredResponse caps how much of a destination's response or a command's
// output is kept.
const maxStoredResponse = 1024 * 1024

var acceptedMethods = []string{http.MethodPost, http.MethodPut, http.MethodPatch}

// signatureHeaders are forwarded verbatim to destinations when the body is
// passed through unmodified, letting them verify the sender's original
// signature. They are dropped when a body transform rewrites the payload,
// since the signature would no longer match.
var signatureHeaders = []string{
	"X-Hub-Signature",
	"X-Hub-Signature-256",
	"X-GitHub-Event",
	"X-GitHub-Delivery",
	"X-Forgejo-Signature",
	"X-Forgejo-Event",
	"X-Forgejo-Event-Type",
	"X-Forgejo-Delivery",
	"X-Gitea-Signature",
	"X-Gitea-Event",
	"X-Gitea-Event-Type",
	"X-Gitea-Delivery",
	"X-Adze-Signature",
}

type Webhook struct {
	routes     *routes.Set
	dispatcher *Dispatcher
	store      *store.Store
	maxBody    int64
}

// NewWebhook returns the webhook handler. A nil store disables recording.
func NewWebhook(rs *routes.Set, d *Dispatcher, st *store.Store, maxBody int64) *Webhook {
	return &Webhook{routes: rs, dispatcher: d, store: st, maxBody: maxBody}
}

func (h *Webhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bodyReader := http.MaxBytesReader(w, r.Body, h.maxBody)
	defer func(bodyReader io.ReadCloser) {
		_ = bodyReader.Close()
	}(bodyReader)

	if !slices.Contains(acceptedMethods, r.Method) {
		w.Header().Set("Allow", strings.Join(acceptedMethods, ", "))
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(bodyReader)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "unable to read request body", http.StatusBadRequest)
		return
	}

	h.process(r, body, h.record(r, body), 1)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintln(w, "accepted")
}

// record stores a received webhook and returns its ID, or 0 if it was not
// stored. Errors are only logged: recording must not break webhook handling.
func (h *Webhook) record(r *http.Request, body []byte) int64 {
	if h.store == nil {
		return 0
	}
	id, err := h.store.Add(context.WithoutCancel(r.Context()), store.Webhook{
		ReceivedAt: time.Now(),
		Method:     r.Method,
		URI:        r.URL.RequestURI(),
		Host:       r.Host,
		Remote:     r.RemoteAddr,
		Headers:    r.Header,
		Body:       body,
	})
	if err != nil {
		slog.Error("Unable to store webhook", "error", err)
		return 0
	}
	return id
}

// Retry matches a stored webhook against the current routes and runs the
// actions of every route that matches.
func (h *Webhook) Retry(ctx context.Context, id int64) error {
	// Once the attempt is marked as running it has to be finished.
	ctx = context.WithoutCancel(ctx)
	stored, err := h.store.Retry(ctx, id)
	if err != nil {
		return err
	}
	u, err := url.ParseRequestURI(stored.URI)
	if err != nil {
		h.finish(id, stored.Attempt, store.StatusFail, nil, nil)
		return fmt.Errorf("rebuild request: %w", err)
	}
	r := &http.Request{Method: stored.Method, URL: u, Host: stored.Host, RemoteAddr: stored.Remote, Header: stored.Headers}
	h.process(r.WithContext(verify.WithReceivedAt(ctx, stored.ReceivedAt)), stored.Body, id, stored.Attempt)
	return nil
}

func (h *Webhook) process(r *http.Request, body []byte, id int64, attempt int) {
	input, jsonValid := parseJSON(body)
	matches := h.routes.Matches(r, body, input, jsonValid)
	names := make([]string, len(matches))
	for i, m := range matches {
		names[i] = m.Route.Name
	}
	if len(matches) == 0 {
		slog.Info("No routes matched webhook",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
			"user_agent", r.UserAgent(),
			"bytes", len(body),
			"json", jsonValid,
		)
	} else {
		slog.Info("Matched routes for webhook",
			"routes", strings.Join(names, ","),
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
			"bytes", len(body),
		)
	}

	if len(matches) == 0 {
		h.finish(id, attempt, store.StatusUnknown, nil, nil)
		return
	}
	h.dispatcher.Run(matches, r, body, input, func(deliveries []store.Delivery) {
		status := store.StatusSuccess
		if slices.ContainsFunc(deliveries, store.Delivery.Failed) {
			status = store.StatusFail
		}
		h.finish(id, attempt, status, names, deliveries)
	})
}

func (h *Webhook) finish(id int64, attempt int, status store.Status, names []string, deliveries []store.Delivery) {
	if id == 0 {
		return
	}
	if err := h.store.Finish(context.Background(), id, attempt, status, names, deliveries); err != nil {
		slog.Error("Unable to store webhook outcome", "id", id, "error", err)
	}
}

func parseJSON(body []byte) (any, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

type Dispatcher struct {
	client   *http.Client
	lookupIP func(context.Context, string, string) ([]netip.Addr, error)
	timeout  time.Duration
	wg       sync.WaitGroup
}

func NewDispatcher(timeout time.Duration, client *http.Client) *Dispatcher {
	if client == nil {
		client = &http.Client{}
	}
	return &Dispatcher{
		client:   client,
		lookupIP: net.DefaultResolver.LookupNetIP,
		timeout:  timeout,
	}
}

// Run starts every action of the matched routes concurrently and calls done
// with their outcomes, in configuration order, once all have finished.
func (d *Dispatcher) Run(matches []*routes.Match, orig *http.Request, body []byte, input any, done func([]store.Delivery)) {
	var actions []func() []store.Delivery
	for _, m := range matches {
		for i := range m.Route.Forward {
			actions = append(actions, func() []store.Delivery { return d.doForwards(m, i, orig, body, input) })
		}
		for _, e := range m.Route.Exec {
			actions = append(actions, func() []store.Delivery { return []store.Delivery{d.doExec(m, e, body)} })
		}
	}
	d.wg.Go(func() {
		groups := make([][]store.Delivery, len(actions))
		var wg sync.WaitGroup
		for i, action := range actions {
			wg.Go(func() { groups[i] = action() })
		}
		wg.Wait()
		done(slices.Concat(groups...))
	})
}

// doForwards renders the payload once and delivers it to either the configured
// destination or every distinct resolved address, sharing the action timeout.
func (d *Dispatcher) doForwards(m *routes.Match, i int, orig *http.Request, body []byte, input any) []store.Delivery {
	f := m.Route.Forward[i]
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	method := strings.ToUpper(strings.TrimSpace(f.Method))
	if method == "" {
		method = http.MethodPost
	}
	out := store.Delivery{Route: m.Route.Name, Kind: store.KindForward, Method: method, Target: f.URL, StartedAt: time.Now()}
	payload, err := m.RenderBody(i, body, input)
	if err != nil {
		return []store.Delivery{forwardFailure(out, fmt.Errorf("render body: %w", err))}
	}
	out.RequestBody = payload
	if !f.Fanout {
		return []store.Delivery{d.doForward(ctx, d.client, m, i, orig, out)}
	}
	return d.fanout(ctx, m, i, orig, out)
}

func forwardFailure(out store.Delivery, err error) store.Delivery {
	out.Error = err.Error()
	out.Duration = time.Since(out.StartedAt)
	slog.Error("Forward failed", "route", out.Route, "url", out.Target, "error", err)
	return out
}

func (d *Dispatcher) doForward(ctx context.Context, client *http.Client, m *routes.Match, i int, orig *http.Request, delivery store.Delivery) (out store.Delivery) {
	out = delivery
	f := m.Route.Forward[i]
	defer func() { out.Duration = time.Since(out.StartedAt) }()
	payload := out.RequestBody
	req, err := http.NewRequestWithContext(ctx, out.Method, f.URL, bytes.NewReader(payload))
	if err != nil {
		return forwardFailure(out, err)
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("User-Agent", "hookmux")

	if ct := f.Headers["Content-Type"]; ct != "" {
		req.Header.Set("Content-Type", ct)
	} else if m.HasTransform(i) {
		req.Header.Set("Content-Type", "application/json")
	} else if orig != nil {
		if ct := orig.Header.Get("Content-Type"); ct != "" {
			req.Header.Set("Content-Type", ct)
		}
	}
	if orig != nil {
		if xff := orig.Header.Get("X-Forwarded-For"); xff != "" {
			req.Header.Set("X-Forwarded-For", xff+", "+orig.RemoteAddr)
		} else {
			req.Header.Set("X-Forwarded-For", orig.RemoteAddr)
		}
	}
	req.Header.Set("X-Hookmux-Route", m.Route.Name)
	if orig != nil && !m.HasTransform(i) {
		for _, name := range signatureHeaders {
			if v := orig.Header.Get(name); v != "" {
				req.Header.Set(name, v)
			}
		}
	}
	for k, v := range f.Headers {
		req.Header.Set(k, v)
	}

	out.RequestHeaders = req.Header

	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		slog.Error("Forward failed", "route", m.Route.Name, "url", out.Target, "error", err)
		return out
	}
	defer func(body io.ReadCloser) {
		if err := body.Close(); err != nil {
			slog.Error("Unable to close reader whilst forwarding request", "error", err)
		}
	}(resp.Body)
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxStoredResponse+1))
	_, _ = io.Copy(io.Discard, resp.Body)
	out.ResponseStatus, out.ResponseHeaders = resp.StatusCode, resp.Header
	out.ResponseBody, out.ResponseTruncated = truncate(respBody)
	out.ResponseTruncated = out.ResponseTruncated || readErr != nil
	if resp.StatusCode >= http.StatusBadRequest {
		out.Error = "destination responded " + resp.Status
		slog.Error("Forward rejected by destination",
			"route", m.Route.Name, "url", out.Target, "status", resp.StatusCode, "duration", time.Since(out.StartedAt))
		return out
	}
	slog.Debug("Forwarded webhook",
		"route", m.Route.Name, "url", out.Target, "status", resp.StatusCode, "duration", time.Since(out.StartedAt))
	return out
}

func truncate(b []byte) ([]byte, bool) {
	if len(b) > maxStoredResponse {
		return b[:maxStoredResponse], true
	}
	return b, false
}

func (d *Dispatcher) doExec(m *routes.Match, e routes.Exec, body []byte) store.Delivery {
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()

	name := e.Command[0]
	cmd := exec.CommandContext(ctx, name, e.Command[1:]...)
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Stdin = bytes.NewReader(body)
	cmd.Env = append(os.Environ(), "HOOKMUX_ROUTE="+m.Route.Name)

	start := time.Now()
	out, err := cmd.CombinedOutput()
	result := store.Delivery{
		Route:          m.Route.Name,
		Kind:           store.KindExec,
		Target:         strings.Join(e.Command, " "),
		RequestBody:    body,
		ResponseStatus: cmd.ProcessState.ExitCode(),
		StartedAt:      start,
		Duration:       time.Since(start),
	}
	result.ResponseBody, result.ResponseTruncated = truncate(out)
	if err != nil {
		result.Error = err.Error()
		slog.Error("Command failed",
			"route", m.Route.Name, "command", name, "error", err,
			"output", strings.TrimSpace(string(out)), "duration", time.Since(start))
		return result
	}
	if len(out) > 0 {
		slog.Debug("Command output",
			"route", m.Route.Name, "command", name, "output", strings.TrimSpace(string(out)))
	}
	slog.Debug("Executed command", "route", m.Route.Name, "command", name, "duration", time.Since(start))
	return result
}

func (d *Dispatcher) Shutdown(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
