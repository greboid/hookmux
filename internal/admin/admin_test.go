package admin

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/greboid/hookmux/internal/routes"
	"github.com/greboid/hookmux/internal/server"
	"github.com/greboid/hookmux/internal/store"
	"github.com/greboid/hookmux/internal/store/storetest"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

// fakeIDP logs in every visitor at once, checking PKCE.
type fakeIDP struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	signer    *rsa.PrivateKey
	challenge string
	nonce     string
	claims    map[string]any // overrides the id_token's claims
	userinfo  map[string]any
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeIDP{key: key, signer: key, claims: map[string]any{}}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{
			"issuer": idp.srv.URL, "authorization_endpoint": idp.srv.URL + "/authorize", "token_endpoint": idp.srv.URL + "/token",
			"jwks_uri": idp.srv.URL + "/keys", "userinfo_endpoint": idp.srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "k", "alg": "RS256", "use": "sig",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		idp.challenge, idp.nonce = r.FormValue("code_challenge"), r.FormValue("nonce")
		http.Redirect(w, r, r.FormValue("redirect_uri")+"?"+url.Values{"code": {"c"}, "state": {r.FormValue("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if sum := sha256.Sum256([]byte(r.FormValue("code_verifier"))); b64(sum[:]) != idp.challenge {
			http.Error(w, "bad verifier", http.StatusBadRequest)
			return
		}
		claims := map[string]any{"iss": idp.srv.URL, "aud": "hookmux", "sub": "u1", "preferred_username": "alex",
			"nonce": idp.nonce, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "groups": []string{"admins"}}
		for k, v := range idp.claims {
			if v == nil {
				delete(claims, k)
			} else {
				claims[k] = v
			}
		}
		payload, _ := json.Marshal(claims)
		signed := b64([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64(payload)
		sum := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, idp.signer, crypto.SHA256, sum[:])
		reply(w, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": signed + "." + b64(sig)})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) { reply(w, idp.userinfo) })
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

type testApp struct {
	url        string
	client     *http.Client
	store      *store.Store
	dispatcher *server.Dispatcher
	webhooks   *server.Webhook
}

func newApp(t *testing.T, idp *fakeIDP, config string) *testApp {
	t.Helper()
	st := storetest.Open(t)
	set, err := routes.Parse([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	a := &testApp{store: st, dispatcher: server.NewDispatcher(5*time.Second, nil)}
	a.webhooks = server.NewWebhook(set, a.dispatcher, st, 1024*1024)
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	auth, err := NewAuth(AuthConfig{Issuer: idp.srv.URL, ClientID: "hookmux", ClientSecret: "s", AllowedGroup: "admins", PublicURL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	h = Handler(st, a.webhooks, auth)
	jar, _ := cookiejar.New(nil)
	a.url, a.client = srv.URL, &http.Client{Jar: jar}
	return a
}

func (a *testApp) receive(t *testing.T, path, body string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("X-Incoming", "in-header")
	a.webhooks.ServeHTTP(httptest.NewRecorder(), r)
	if err := a.dispatcher.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (a *testApp) fetch(t *testing.T, method, path string, headers ...string) (int, string, *url.URL) {
	t.Helper()
	req, err := http.NewRequest(method, a.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Request.URL
}

const noopConfig = `{routes: [{name: discard, match: '.ok', noop: true}]}`

func TestLoginFlow(t *testing.T) {
	a := newApp(t, newFakeIDP(t), noopConfig)
	a.receive(t, "/hook", `{}`)
	for _, path := range []string{"/admin/logout", "/admin/webhooks/1/retry"} {
		want := http.StatusUnauthorized
		if path == "/admin/logout" {
			want = http.StatusOK
		}
		if code, _, _ := a.fetch(t, "POST", path); code != want {
			t.Errorf("logged out POST %s = %d; want %d", path, code, want)
		}
	}
	if w, _ := a.store.Get(t.Context(), 1); w.Attempt != 1 {
		t.Error("logged out retry ran")
	}
	code, body, at := a.fetch(t, "GET", "/admin/webhooks/1")
	if code != 200 || at.Path != "/admin/webhooks/1" || !strings.Contains(body, "alex") {
		t.Fatalf("login ended at %s with %d: %s", at, code, body)
	}
	u, _ := url.Parse(a.url)
	old := a.client.Jar.Cookies(u)
	if code, _, _ := a.fetch(t, "POST", "/admin/logout"); code != 200 {
		t.Errorf("logout = %d", code)
	}
	a.client.Jar.SetCookies(u, old)
	if code, _, _ := a.fetch(t, "POST", "/admin/webhooks/1/retry"); code != 401 {
		t.Errorf("old session after logout = %d; want 401", code)
	}
}

func TestLoginRefused(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		claims, userinfo map[string]any
		signer           *rsa.PrivateKey
		code             int
	}{
		"other group":            {claims: map[string]any{"groups": []string{"users"}}, code: 403},
		"no groups anywhere":     {claims: map[string]any{"groups": nil}, userinfo: map[string]any{"sub": "u1"}, code: 403},
		"groups in userinfo":     {claims: map[string]any{"groups": nil}, userinfo: map[string]any{"sub": "u1", "groups": []string{"admins"}}, code: 200},
		"another user's details": {claims: map[string]any{"groups": nil}, userinfo: map[string]any{"sub": "u2", "groups": []string{"admins"}}, code: 401},
		"wrong nonce":            {claims: map[string]any{"nonce": "x"}, code: 401},
		"wrong audience":         {claims: map[string]any{"aud": "x"}, code: 401},
		"expired":                {claims: map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, code: 401},
		"wrong signature":        {signer: other, code: 401},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIDP(t)
			if tc.claims != nil {
				idp.claims = tc.claims
			}
			if tc.signer != nil {
				idp.signer = tc.signer
			}
			idp.userinfo = tc.userinfo
			if code, body, _ := newApp(t, idp, noopConfig).fetch(t, "GET", "/admin"); code != tc.code {
				t.Errorf("login = %d %s; want %d", code, body, tc.code)
			}
		})
	}
}

func TestCallbackNeedsOwnState(t *testing.T) {
	if code, _, _ := newApp(t, newFakeIDP(t), noopConfig).fetch(t, "GET", "/admin/callback?code=c&state="); code != 400 {
		t.Errorf("callback without a login = %d; want 400", code)
	}
}

func TestSessionExpires(t *testing.T) {
	a, err := NewAuth(AuthConfig{Issuer: "https://i", ClientID: "c", AllowedGroup: "g", PublicURL: "https://p"})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "__Host-hookmux_session", Value: "t"})
	a.sessions["t"] = session{user: "alex", expires: time.Now().Add(time.Minute)}
	if _, ok := a.user(r); !ok {
		t.Error("live session refused")
	}
	a.sessions["t"] = session{user: "alex", expires: time.Now().Add(-time.Second)}
	if _, ok := a.user(r); ok {
		t.Error("expired session accepted")
	}
}

func TestNewAuthValidation(t *testing.T) {
	valid := AuthConfig{Issuer: "https://i", ClientID: "c", AllowedGroup: "g", PublicURL: "https://p"}
	for name, change := range map[string]func(*AuthConfig){
		"no issuer":        func(c *AuthConfig) { c.Issuer = "" },
		"no client ID":     func(c *AuthConfig) { c.ClientID = "" },
		"no group":         func(c *AuthConfig) { c.AllowedGroup = "" },
		"no public URL":    func(c *AuthConfig) { c.PublicURL = "" },
		"URL with path":    func(c *AuthConfig) { c.PublicURL = "https://p/sub" },
		"URL without host": func(c *AuthConfig) { c.PublicURL = "p" },
	} {
		cfg := valid
		change(&cfg)
		if _, err := NewAuth(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestListAndDetail(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Reply", "reply-header")
		if r.URL.Path == "/bad" {
			w.WriteHeader(http.StatusTeapot)
		}
		_, _ = io.WriteString(w, "<script>reply</script>")
	}))
	t.Cleanup(target.Close)
	a := newApp(t, newFakeIDP(t), `
routes:
  - name: good-route
    match: '.kind == "good"'
    forward: [{url: `+target.URL+`/good, headers: {X-Outgoing: out-header}, body: '{sent: .kind}'}]
  - name: bad-route
    match: '.kind == "bad"'
    forward: [{url: `+target.URL+`/bad}]
`)
	a.receive(t, "/one", `{"kind":"good"}`)
	a.receive(t, "/two", `{"kind":"bad"}`)
	a.receive(t, "/three", `{"kind":"other","event":"built","title":"<b>release"}`)

	for status, id := range map[string]string{"success": "1", "fail": "2", "unknown": "3"} {
		_, body, _ := a.fetch(t, "GET", "/admin?status="+status)
		for _, other := range []string{"1", "2", "3"} {
			if got := strings.Contains(body, `"/admin/webhooks/`+other+`"`); got != (other == id) {
				t.Errorf("status %s lists webhook %s: %v", status, other, got)
			}
		}
	}
	_, all, _ := a.fetch(t, "GET", "/admin")
	if strings.Count(all, "/admin/webhooks/") != 3 {
		t.Errorf("full list does not have 3 webhooks: %s", all)
	}
	for _, want := range []string{"built", "&lt;b&gt;release", "POST /one"} {
		if !strings.Contains(all, want) {
			t.Errorf("list is missing %q: %s", want, all)
		}
	}
	if code, _, _ := a.fetch(t, "GET", "/admin?status=x"); code != 400 {
		t.Errorf("unknown status = %d; want 400", code)
	}

	_, body, _ := a.fetch(t, "GET", "/admin/webhooks/1")
	for _, want := range []string{"in-header", "&#34;kind&#34;: &#34;good&#34;", "out-header", "&#34;sent&#34;: &#34;good&#34;", "reply-header", "&lt;script&gt;reply", "status 200"} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page is missing %q: %s", want, body)
		}
	}
	if _, body, _ := a.fetch(t, "GET", "/admin/webhooks/2"); !strings.Contains(body, "418") || !strings.Contains(body, "&lt;script&gt;reply") {
		t.Errorf("failed delivery is missing its response: %s", body)
	}
	if code, _, _ := a.fetch(t, "GET", "/admin/webhooks/99"); code != 404 {
		t.Errorf("missing webhook = %d; want 404", code)
	}
}

func TestPagination(t *testing.T) {
	a := newApp(t, newFakeIDP(t), noopConfig)
	for range pageSize + 1 {
		a.receive(t, "/", `{}`)
	}
	_, body, _ := a.fetch(t, "GET", "/admin?status=unknown")
	if n := strings.Count(body, "/admin/webhooks/"); n != pageSize || !strings.Contains(body, "status=unknown&amp;before=2") {
		t.Fatalf("first page has %d webhooks: %s", n, body)
	}
	_, body, _ = a.fetch(t, "GET", "/admin?status=unknown&before=2")
	if strings.Count(body, "/admin/webhooks/") != 1 || strings.Contains(body, "Older") {
		t.Errorf("last page is wrong: %s", body)
	}
}

func TestRetry(t *testing.T) {
	a := newApp(t, newFakeIDP(t), noopConfig)
	a.receive(t, "/", `{"ok":true}`)
	a.fetch(t, "GET", "/admin")

	if code, _, _ := a.fetch(t, "POST", "/admin/webhooks/1/retry", "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Errorf("cross-site retry = %d; want 403", code)
	}
	code, _, at := a.fetch(t, "POST", "/admin/webhooks/1/retry", "Sec-Fetch-Site", "same-origin")
	if code != 200 || at.Path != "/admin/webhooks/1" {
		t.Errorf("retry ended at %s with %d", at, code)
	}
	if err := a.dispatcher.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w, err := a.store.Get(t.Context(), 1); err != nil || w.Attempt != 2 || w.Status != store.StatusSuccess {
		t.Errorf("after retry: %+v, %v", w, err)
	}
	if code, _, _ := a.fetch(t, "POST", "/admin/webhooks/99/retry"); code != 404 {
		t.Errorf("retry of missing webhook = %d; want 404", code)
	}
}
