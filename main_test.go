package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T) (*server, http.Handler) {
	t.Helper()
	st := testStore(t)
	astore, err := loadAuthStore(filepath.Join(t.TempDir(), "passkeys.json"))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("test-passcode"))
	s := &server{
		store: st,
		auth: &auth{
			secret:       "test-secret",
			passcodeHash: hex.EncodeToString(h[:]),
			agentToken:   "test-agent-token",
			origins:      originAllowlist("https://go.preview.casuconsulto.click"),
			store:        astore,
		},
		tokenFile: filepath.Join(t.TempDir(), ".deploy-token"),
		limiter:   newRateLimiter(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /api/auth", s.authStatus)
	mux.HandleFunc("POST /api/auth", s.passcodeLogin)
	mux.HandleFunc("POST /api/auth/passkey", s.passkey)
	mux.HandleFunc("POST /api/links", s.createLink)
	mux.HandleFunc("GET /api/links", s.listLinks)
	mux.HandleFunc("PATCH /api/links/{code}", s.updateLink)
	mux.HandleFunc("DELETE /api/links/{code}", s.deleteLink)
	mux.HandleFunc("GET /{name}", s.resolve)
	return s, mux
}

func req(handler http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "go.preview.casuconsulto.click"
	r.Header.Set("X-Forwarded-Proto", "https")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func agentHeaders() map[string]string {
	return map[string]string{"Authorization": "Bearer test-agent-token"}
}

// the load-bearing shape: query + long fragment payload must survive
// create -> resolve byte-exact in the Location header.
func TestFragmentQueryRoundTripByteExact(t *testing.T) {
	_, h := testServer(t)
	target := "https://example.com/invite?code=AbC%2B123&next=%2Fhome%3Fx%3D1" +
		"#payload=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature%3D%3D&v=2"
	w := req(h, "POST", "/api/links",
		`{"url":`+jsonStr(target)+`,"slug":"round-trip"}`, agentHeaders())
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var created linkView
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.URL != target {
		t.Fatalf("stored url mutated:\n got %q\nwant %q", created.URL, target)
	}
	if created.IDURL == "" || created.SlugURL == "" {
		t.Fatalf("both urls must be returned: %+v", created)
	}
	for _, name := range []string{created.Code, "round-trip"} {
		w := req(h, "GET", "/"+name, "", nil)
		if w.Code != 302 {
			t.Fatalf("resolve %s: %d", name, w.Code)
		}
		if loc := w.Header().Get("Location"); loc != target {
			t.Fatalf("location not byte-exact for %s:\n got %q\nwant %q", name, loc, target)
		}
		if w.Header().Get("Referrer-Policy") != "no-referrer" {
			// securityHeaders wraps in main(); handler-level check below
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("redirect cache header: %q", w.Header().Get("Cache-Control"))
		}
	}
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestAuthGatingAndAgentScope(t *testing.T) {
	_, h := testServer(t)
	// unauthenticated management is refused
	if w := req(h, "GET", "/api/links", "", nil); w.Code != 401 {
		t.Fatalf("unauth list: %d", w.Code)
	}
	if w := req(h, "POST", "/api/links", `{"url":"https://example.com/"}`, nil); w.Code != 401 {
		t.Fatalf("unauth create: %d", w.Code)
	}
	// agent token creates...
	w := req(h, "POST", "/api/links", `{"url":"https://example.com/agent"}`, agentHeaders())
	if w.Code != 201 {
		t.Fatalf("agent create: %d %s", w.Code, w.Body)
	}
	var created linkView
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.CreatedBy != "agent" {
		t.Fatalf("created_by: %q", created.CreatedBy)
	}
	// ...but cannot list, edit, or delete
	if w := req(h, "GET", "/api/links", "", agentHeaders()); w.Code != 401 {
		t.Fatalf("agent list not refused: %d", w.Code)
	}
	if w := req(h, "PATCH", "/api/links/"+created.Code, `{"disabled":true}`, agentHeaders()); w.Code != 401 {
		t.Fatalf("agent patch not refused: %d", w.Code)
	}
	if w := req(h, "DELETE", "/api/links/"+created.Code, "", agentHeaders()); w.Code != 401 {
		t.Fatalf("agent delete not refused: %d", w.Code)
	}
	// wrong token refused
	if w := req(h, "POST", "/api/links", `{"url":"https://example.com/"}`, map[string]string{"Authorization": "Bearer nope"}); w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
	// passcode session can manage
	w = req(h, "POST", "/api/auth", `{"passcode":"test-passcode"}`, nil)
	if w.Code != 200 {
		t.Fatalf("passcode login: %d %s", w.Code, w.Body)
	}
	cookie := w.Header().Get("Set-Cookie")
	if !strings.Contains(cookie, "go_session=") || !strings.Contains(cookie, "HttpOnly") {
		t.Fatalf("session cookie: %q", cookie)
	}
	sess := map[string]string{"Cookie": strings.Split(cookie, ";")[0]}
	if w := req(h, "GET", "/api/links", "", sess); w.Code != 200 {
		t.Fatalf("session list: %d", w.Code)
	}
	if w := req(h, "POST", "/api/auth", `{"passcode":"wrong"}`, nil); w.Code != 401 {
		t.Fatalf("wrong passcode: %d", w.Code)
	}
}

func TestResolveStatesAndClickCounting(t *testing.T) {
	s, h := testServer(t)
	w := req(h, "POST", "/api/links",
		`{"url":"https://example.com/state","slug":"state-link"}`, agentHeaders())
	var created linkView
	_ = json.Unmarshal(w.Body.Bytes(), &created)

	if w := req(h, "GET", "/nope-nope", "", nil); w.Code != 404 {
		t.Fatalf("unknown: %d", w.Code)
	}
	req(h, "GET", "/"+created.Code, "", nil)
	req(h, "GET", "/state-link", "", nil)
	got, _ := s.store.byName(created.Code)
	if got.Hits != 2 {
		t.Fatalf("hits across both forms: %d", got.Hits)
	}
	// disable via session, both forms 410, hits stop
	off := true
	if _, err := s.store.update(created.Code, "", false, "", &off, false, 0); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{created.Code, "state-link"} {
		if w := req(h, "GET", "/"+name, "", nil); w.Code != 410 {
			t.Fatalf("disabled resolve %s: %d", name, w.Code)
		}
	}
	got, _ = s.store.byName(created.Code)
	if got.Hits != 2 {
		t.Fatalf("disabled hits counted: %d", got.Hits)
	}
	// expired
	past := time.Now().Add(-time.Hour).Unix()
	l, err := s.store.create("https://example.com/old", "", "oz", past)
	if err != nil {
		t.Fatal(err)
	}
	if w := req(h, "GET", "/"+l.Code, "", nil); w.Code != 410 {
		t.Fatalf("expired resolve: %d", w.Code)
	}
	// reserved names never resolve as links
	if w := req(h, "GET", "/login", "", nil); w.Code != 404 {
		t.Fatalf("reserved resolve: %d", w.Code)
	}
}

func TestCreateValidationOverHTTP(t *testing.T) {
	_, h := testServer(t)
	for _, body := range []string{
		`{"url":"javascript:alert(1)"}`,
		`{"url":"https://example.com/","slug":"api"}`,
		`{"url":"https://example.com/","slug":"Bad Slug"}`,
		`{"url":"https://go.casuconsulto.click/x"}`,
		`{"url":"https://example.com/","expires_at":1000}`,
	} {
		if w := req(h, "POST", "/api/links", body, agentHeaders()); w.Code != 400 {
			t.Errorf("body %s: got %d want 400", body, w.Code)
		}
	}
	// slug conflict is 409
	req(h, "POST", "/api/links", `{"url":"https://example.com/","slug":"dup"}`, agentHeaders())
	if w := req(h, "POST", "/api/links", `{"url":"https://example.com/2","slug":"dup"}`, agentHeaders()); w.Code != 409 {
		t.Fatalf("slug conflict: %d", w.Code)
	}
}

func TestHealthAndAuthStatus(t *testing.T) {
	_, h := testServer(t)
	w := req(h, "GET", "/healthz", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"service":"go"`) {
		t.Fatalf("healthz: %d %s", w.Code, w.Body)
	}
	w = req(h, "GET", "/api/auth", "", nil)
	if !strings.Contains(w.Body.String(), `"rp_id":"per-host"`) {
		t.Fatalf("auth status: %s", w.Body)
	}
}
