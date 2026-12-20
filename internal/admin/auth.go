// Package admin serves the web UI for inspecting and retrying webhooks.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionLifetime = 12 * time.Hour
	loginLifetime   = 10 * time.Minute
	oidcTimeout     = 15 * time.Second
)

type AuthConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string // empty for public clients
	// AllowedGroup is the group whose members may log in.
	AllowedGroup string
	// PublicURL is where browsers reach the admin UI.
	PublicURL string
}

// Auth restricts the admin UI to members of an OIDC group. Sessions are
// held in memory, so a restart logs everyone out.
type Auth struct {
	cfg    AuthConfig
	secure bool
	hc     *http.Client

	providerMu sync.Mutex
	provider   *oidc.Provider

	mu       sync.Mutex
	sessions map[string]session
}

type session struct {
	user    string
	expires time.Time
}

func NewAuth(cfg AuthConfig) (*Auth, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.AllowedGroup == "" || cfg.PublicURL == "" {
		return nil, errors.New("OIDC login needs an issuer, a client ID, an allowed group and hookmux's public URL")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid public URL %q", cfg.PublicURL)
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	return &Auth{
		cfg: cfg, secure: u.Scheme == "https",
		hc:       &http.Client{Timeout: oidcTimeout},
		sessions: map[string]session{},
	}, nil
}

func (a *Auth) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/callback", a.callback)
	mux.HandleFunc("POST /admin/logout", a.logout)
}

// getProvider discovers the provider on first use, so that hookmux starts
// while the provider is down.
func (a *Auth) getProvider(ctx context.Context) (*oidc.Provider, error) {
	a.providerMu.Lock()
	defer a.providerMu.Unlock()
	if a.provider == nil {
		p, err := oidc.NewProvider(ctx, a.cfg.Issuer)
		if err != nil {
			return nil, fmt.Errorf("discovering the OIDC provider: %w", err)
		}
		a.provider = p
	}
	return a.provider, nil
}

func (a *Auth) oauth(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     a.cfg.ClientID,
		ClientSecret: a.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  a.cfg.PublicURL + "/admin/callback",
		Scopes:       []string{oidc.ScopeOpenID, "profile", "groups"},
	}
}

func (a *Auth) cookieName(name string) string {
	if a.secure {
		return "__Host-hookmux_" + name
	}
	return "hookmux_" + name
}

func (a *Auth) setCookie(w http.ResponseWriter, name, value string, age time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: a.cookieName(name), Value: value, Path: "/", MaxAge: int(age / time.Second),
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (a *Auth) clearCookie(w http.ResponseWriter, name string) {
	a.setCookie(w, name, "", -time.Second)
}

// loginState is kept by the browser between the login redirect and callback.
type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"u"`
}

// login sends the browser to the provider, to return to the requested page.
func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), a.hc), oidcTimeout)
	defer cancel()
	provider, err := a.getProvider(ctx)
	if err != nil {
		slog.Error("login failed", "error", err)
		http.Error(w, "the login provider is unavailable", http.StatusBadGateway)
		return
	}
	st := loginState{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(), Next: r.URL.RequestURI()}
	blob, err := json.Marshal(st)
	if err != nil {
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	a.setCookie(w, "login", base64.RawURLEncoding.EncodeToString(blob), loginLifetime)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, a.oauth(provider).AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusSeeOther)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var st loginState
	if c, err := r.Cookie(a.cookieName("login")); err == nil {
		if blob, err := base64.RawURLEncoding.DecodeString(c.Value); err == nil {
			_ = json.Unmarshal(blob, &st)
		}
	}
	if st.State == "" || subtle.ConstantTimeCompare([]byte(st.State), []byte(r.FormValue("state"))) != 1 {
		http.Error(w, "this login has expired or was not started here; open the admin UI again", http.StatusBadRequest)
		return
	}
	a.clearCookie(w, "login")
	if e := r.FormValue("error"); e != "" {
		slog.Warn("login refused by the provider", "error", e, "description", r.FormValue("error_description"))
		http.Error(w, "the login provider refused the login", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), a.hc), oidcTimeout)
	defer cancel()
	who, err := a.identify(ctx, r.FormValue("code"), st)
	if err != nil {
		slog.Warn("login failed", "error", err, "remote", r.RemoteAddr)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	if !slices.Contains(who.Groups, a.cfg.AllowedGroup) {
		slog.Warn("login denied: not in the allowed group", "user", who.name(), "sub", who.Subject, "remote", r.RemoteAddr)
		http.Error(w, "your account may not use hookmux", http.StatusForbidden)
		return
	}
	token := rand.Text()
	now := time.Now()
	a.mu.Lock()
	maps.DeleteFunc(a.sessions, func(_ string, s session) bool { return !now.Before(s.expires) })
	a.sessions[token] = session{user: who.name(), expires: now.Add(sessionLifetime)}
	a.mu.Unlock()
	slog.Info("logged in", "user", who.name(), "sub", who.Subject, "remote", r.RemoteAddr)
	a.setCookie(w, "session", token, sessionLifetime)
	if st.Next != "/admin" && !strings.HasPrefix(st.Next, "/admin?") && !strings.HasPrefix(st.Next, "/admin/") {
		st.Next = "/admin"
	}
	http.Redirect(w, r, a.cfg.PublicURL+st.Next, http.StatusSeeOther)
}

type claims struct {
	Subject  string   `json:"sub"`
	Username string   `json:"preferred_username"`
	Name     string   `json:"name"`
	Groups   []string `json:"groups"`
}

func (c claims) name() string {
	for _, s := range []string{c.Username, c.Name} {
		if s != "" {
			return s
		}
	}
	return c.Subject
}

// identify exchanges the code for the user's verified claims.
func (a *Auth) identify(ctx context.Context, code string, st loginState) (claims, error) {
	var c claims
	provider, err := a.getProvider(ctx)
	if err != nil {
		return c, err
	}
	token, err := a.oauth(provider).Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return c, fmt.Errorf("exchanging the code: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return c, errors.New("the token response has no id_token")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: a.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return c, err
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		return c, errors.New("the id_token nonce does not match")
	}
	if err := idToken.Claims(&c); err != nil {
		return c, err
	}
	// Some providers only put groups in the userinfo response.
	if c.Groups == nil && provider.UserInfoEndpoint() != "" {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return c, fmt.Errorf("fetching userinfo: %w", err)
		}
		if info.Subject != idToken.Subject {
			return c, errors.New("the userinfo subject does not match the id_token")
		}
		if err := info.Claims(&c); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(a.cookieName("session")); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	a.clearCookie(w, "session")
	// Not a redirect to the page, which would log straight back in.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, `<!DOCTYPE html><html lang="en"><title>hookmux</title><p>Logged out of hookmux. <a href="/admin">Log in again</a></p></html>`)
}

func (a *Auth) user(r *http.Request) (string, bool) {
	c, err := r.Cookie(a.cookieName("session"))
	if err != nil {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || !time.Now().Before(s.expires) {
		return "", false
	}
	return s.user, true
}

type userKey struct{}

func userOf(r *http.Request) string {
	user, _ := r.Context().Value(userKey{}).(string)
	return user
}

// require serves h to logged-in users only.
func (a *Auth) require(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if user, ok := a.user(r); ok {
			h(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "not logged in; open the admin UI to log in", http.StatusUnauthorized)
			return
		}
		a.login(w, r)
	}
}
