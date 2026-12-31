package main

// synthetic IdP stub: ES256 signing key, /token, /userinfo,
// /jwks.json with the same shapes as auth.casuconsulto.click.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var (
	stubScopes    []string
	stubChallenge string
	stubNonce     string
)

func stubIdP(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, r *http.Request) {
		pad := func(b *big.Int) string {
			raw := b.Bytes()
			out := make([]byte, 32)
			copy(out[32-len(raw):], raw)
			return b64urlEncode(out)
		}
		writeJSON(w, 200, map[string]any{"keys": []map[string]any{{
			"kty": "EC", "crv": "P-256", "kid": "test-kid",
			"x": pad(key.X), "y": pad(key.Y), "alg": "ES256", "use": "sig",
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "go" ||
			r.Form.Get("client_secret") != "test-client-secret" ||
			r.Form.Get("grant_type") != "authorization_code" ||
			r.Form.Get("redirect_uri") != "https://go.casuconsulto.click/auth/callback" {
			writeJSON(w, 401, map[string]string{"error": "invalid_client"})
			return
		}
		ch := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if b64urlEncode(ch[:]) != stubChallenge {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		now := time.Now().Unix()
		header := b64urlEncode([]byte(`{"alg":"ES256","typ":"JWT","kid":"test-kid"}`))
		claims, _ := json.Marshal(map[string]any{
			"iss": srv.URL, "sub": "principal-1", "aud": "go",
			"exp": now + 600, "iat": now, "nonce": stubNonce,
			"preferred_username": "oz",
		})
		input := header + "." + b64urlEncode(claims)
		digest := sha256.Sum256([]byte(input))
		rr, ss, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Error(err)
		}
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		writeJSON(w, 200, map[string]any{
			"access_token": "stub-access", "token_type": "Bearer",
			"expires_in": 3600, "scope": strings.Join(stubScopes, " "),
			"id_token": input + "." + b64urlEncode(sig),
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer stub-access" {
			writeJSON(w, 401, map[string]string{"error": "invalid_token"})
			return
		}
		// estate-wide scopes incl *:* — client must not adopt
		// beyond its allowed set
		writeJSON(w, 200, map[string]any{
			"sub": "principal-1", "preferred_username": "oz",
			"scopes": []string{"*:*"}, "roles": []string{"admin"},
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// loginAs runs the full redirect dance against the stub and
// returns cookie + csrf headers for the minted session.
func loginAs(t *testing.T, h http.Handler, scopes ...string) map[string]string {
	t.Helper()
	stubScopes = append([]string{"openid", "profile"}, scopes...)
	w := req(h, "GET", "/auth/login", "", nil)
	if w.Code != 303 {
		t.Fatalf("login redirect: %d %s", w.Code, w.Body)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("client_id") != "go" || q.Get("state") == "" ||
		q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatalf("authorize params: %s", loc)
	}
	stubChallenge = q.Get("code_challenge")
	stubNonce = q.Get("nonce")
	pending := ""
	for _, c := range w.Result().Cookies() {
		if c.Name == pendingCookieName {
			pending = c.Name + "=" + c.Value
			if !c.HttpOnly || !c.Secure {
				t.Fatalf("pending cookie flags: %+v", c)
			}
		}
	}
	if pending == "" {
		t.Fatal("no pending cookie")
	}
	w = req(h, "GET", "/auth/callback?code=stub-code&state="+q.Get("state"),
		"", map[string]string{"Cookie": pending})
	if w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Fatalf("callback: %d %s", w.Code, w.Body)
	}
	sess := ""
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			sess = c.Name + "=" + c.Value
			if !c.HttpOnly || !c.Secure || c.MaxAge != 24*3600 {
				t.Fatalf("session cookie: %+v", c)
			}
		}
	}
	if sess == "" {
		t.Fatal("no session cookie")
	}
	w = req(h, "GET", "/api/auth", "", map[string]string{"Cookie": sess})
	var status struct {
		LoggedIn bool     `json:"logged_in"`
		Scopes   []string `json:"scopes"`
		CSRF     string   `json:"csrf"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil ||
		!status.LoggedIn || status.CSRF == "" {
		t.Fatalf("auth status after login: %s", w.Body)
	}
	return map[string]string{"Cookie": sess, "X-CSRF-Token": status.CSRF}
}

func TestUnauthedRedirectsToIdPAndOldCookieRefused(t *testing.T) {
	_, h := testServer(t)
	if w := req(h, "GET", "/", "", nil); w.Code != 303 ||
		w.Header().Get("Location") != "/auth/login" {
		t.Fatalf("unauthed root: %d %q", w.Code, w.Header().Get("Location"))
	}
	// old passcode cookie never accepted, however well-formed
	old := map[string]string{"Cookie": "go_session=oz.9999999999.whatever"}
	if w := req(h, "GET", "/api/links", "", old); w.Code != 401 {
		t.Fatalf("old cookie list: %d", w.Code)
	}
	if w := req(h, "GET", "/", "", old); w.Code != 303 {
		t.Fatalf("old cookie root: %d", w.Code)
	}
	// passcode + passkey login endpoints are gone
	if w := req(h, "POST", "/api/auth", `{"passcode":"test-passcode"}`, nil); w.Code == 200 {
		t.Fatal("passcode login still works")
	}
	if w := req(h, "POST", "/api/auth/passkey", `{"action":"login-options"}`, nil); w.Code == 200 {
		t.Fatal("passkey login still works")
	}
	// callback without pending/state refused
	if w := req(h, "GET", "/auth/callback?code=x&state=y", "", nil); w.Code != 401 {
		t.Fatalf("stateless callback: %d", w.Code)
	}
}

func TestScopeMatrixAndCSRF(t *testing.T) {
	_, h := testServer(t)
	// create-only: can create, cannot read list targets, cannot manage
	createOnly := loginAs(t, h, scopeCreate)
	w := req(h, "POST", "/api/links", `{"url":"https://example.com/c"}`, createOnly)
	if w.Code != 201 {
		t.Fatalf("create-only create: %d %s", w.Code, w.Body)
	}
	var created linkView
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.CreatedBy != "oz" {
		t.Fatalf("created_by from principal: %q", created.CreatedBy)
	}
	if w := req(h, "GET", "/api/links", "", createOnly); w.Code != 403 {
		t.Fatalf("create-only list: %d", w.Code)
	}
	if w := req(h, "PATCH", "/api/links/"+created.Code, `{"disabled":true}`, createOnly); w.Code != 403 {
		t.Fatalf("create-only disable: %d", w.Code)
	}
	if w := req(h, "DELETE", "/api/links/"+created.Code, "", createOnly); w.Code != 403 {
		t.Fatalf("create-only delete: %d", w.Code)
	}
	// manage session without csrf cannot mutate; with csrf can
	manage := loginAs(t, h, scopeCreate, scopeRead, scopeManage)
	noCSRF := map[string]string{"Cookie": manage["Cookie"]}
	if w := req(h, "PATCH", "/api/links/"+created.Code, `{"disabled":true}`, noCSRF); w.Code != 403 {
		t.Fatalf("csrf-less patch: %d", w.Code)
	}
	badCSRF := map[string]string{"Cookie": manage["Cookie"], "X-CSRF-Token": "nope"}
	if w := req(h, "DELETE", "/api/links/"+created.Code, "", badCSRF); w.Code != 403 {
		t.Fatalf("bad-csrf delete: %d", w.Code)
	}
	if w := req(h, "PATCH", "/api/links/"+created.Code, `{"disabled":true}`, manage); w.Code != 200 {
		t.Fatalf("manage patch: %d %s", w.Code, w.Body)
	}
	if w := req(h, "GET", "/api/links", "", manage); w.Code != 200 ||
		!strings.Contains(w.Body.String(), "example.com/c") {
		t.Fatalf("manage list: %d %s", w.Code, w.Body)
	}
	// logout needs csrf, then session is dead
	if w := req(h, "POST", "/api/auth/logout", `{}`, noCSRF); w.Code != 403 {
		t.Fatalf("csrf-less logout: %d", w.Code)
	}
	if w := req(h, "POST", "/api/auth/logout", `{}`, manage); w.Code != 200 {
		t.Fatalf("logout: %d", w.Code)
	}
	if w := req(h, "GET", "/api/links", "", manage); w.Code != 401 {
		t.Fatalf("session after logout: %d", w.Code)
	}
}

func TestFailClosedUnconfigured(t *testing.T) {
	s, h := testServer(t)
	s.auth.clientSecret = ""
	if w := req(h, "GET", "/auth/login", "", nil); w.Code != 503 {
		t.Fatalf("unconfigured login: %d", w.Code)
	}
	if w := req(h, "GET", "/api/links", "", nil); w.Code != 503 {
		// agent path also absent here; refusal either way, never 200
		if w.Code == 200 {
			t.Fatal("unconfigured list served")
		}
	}
	// public resolve still public
	w := req(h, "POST", "/api/links", `{"url":"https://example.com/pub","slug":"pub-link"}`, agentHeaders())
	if w.Code != 201 {
		t.Fatalf("agent create unconfigured-idp: %d", w.Code)
	}
	if w := req(h, "GET", "/pub-link", "", nil); w.Code != 302 {
		t.Fatalf("public resolve: %d", w.Code)
	}
}
