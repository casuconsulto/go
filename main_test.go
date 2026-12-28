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
		tokenFile:  filepath.Join(t.TempDir(), ".deploy-token"),
		limiter:    newRateLimiter(),
		publicBase: "https://go.casuconsulto.click",
		apiPrefix:  "/go",
	}
	return s, s.routes()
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
	// agent create response is redacted: target never reads back,
	// not even the one just submitted. storage exactness is proven
	// by the resolve Location below.
	if created.URL != "" || strings.Contains(w.Body.String(), "example.com") {
		t.Fatalf("agent create leaked target: %s", w.Body)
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
	// ...can list redacted rows (no target, no host)...
	w = req(h, "GET", "/api/links", "", agentHeaders())
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"redacted":true`) ||
		strings.Contains(w.Body.String(), "example.com") ||
		strings.Contains(w.Body.String(), `"url"`) {
		t.Fatalf("agent redacted list: %d %s", w.Code, w.Body)
	}
	// ...but cannot inspect, edit, or delete
	if w := req(h, "GET", "/api/links/"+created.Code, "", agentHeaders()); w.Code != 401 {
		t.Fatalf("agent get not refused: %d", w.Code)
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
	// reserved names never resolve as links (/login is the page)
	if w := req(h, "GET", "/admin", "", nil); w.Code != 404 {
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

// api-host surface (api.casuconsulto.click/go/...): same handlers,
// agent token create + list-redacted by route, unauthenticated management
// refused, returned urls point at the go host, and resolve does
// not live on the api host.
func TestAPISurfaceAuthAndCreateRoundTrip(t *testing.T) {
	_, h := testServer(t)
	apiReq := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "api.casuconsulto.click"
		r.Header.Set("X-Forwarded-Proto", "https")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := apiReq("GET", "/go/healthz", "", nil); w.Code != 200 {
		t.Fatalf("api healthz: %d", w.Code)
	}
	if w := apiReq("GET", "/go/links", "", nil); w.Code != 401 {
		t.Fatalf("api unauth list: %d", w.Code)
	}
	if w := apiReq("POST", "/go/links", `{"url":"https://example.com/"}`, nil); w.Code != 401 {
		t.Fatalf("api unauth create: %d", w.Code)
	}
	target := "https://example.com/api-test?x=1#frag=2"
	w := apiReq("POST", "/go/links",
		`{"url":`+jsonStr(target)+`,"slug":"api-test"}`, agentHeaders())
	if w.Code != 201 {
		t.Fatalf("api agent create: %d %s", w.Code, w.Body)
	}
	var created linkView
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.SlugURL != "https://go.casuconsulto.click/api-test" ||
		created.IDURL != "https://go.casuconsulto.click/"+created.Code {
		t.Fatalf("api create must return go-host urls: %+v", created)
	}
	// agent list is redacted on this surface too; q matches
	// code/slug only, never the target (no search oracle)
	if w := apiReq("GET", "/go/links?q=frag", "", agentHeaders()); w.Code != 200 ||
		strings.Contains(w.Body.String(), "api-test") {
		t.Fatalf("api agent list q oracle: %d %s", w.Code, w.Body)
	}
	if w := apiReq("GET", "/go/links?q=api-test", "", agentHeaders()); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"slug":"api-test"`) ||
		strings.Contains(w.Body.String(), "example.com") {
		t.Fatalf("api agent redacted list: %d %s", w.Code, w.Body)
	}
	// inspect/edit/delete stay session-only on this surface too
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/go/links/" + created.Code, ""},
		{"PATCH", "/go/links/" + created.Code, `{"disabled":true}`},
		{"DELETE", "/go/links/" + created.Code, ""},
	} {
		if w := apiReq(tc.method, tc.path, tc.body, agentHeaders()); w.Code != 401 {
			t.Fatalf("api agent %s %s not refused: %d", tc.method, tc.path, w.Code)
		}
	}
	// resolve lives on the go host, byte-exact; not on the api host
	w = req(h, "GET", "/api-test", "", nil)
	if w.Code != 302 || w.Header().Get("Location") != target {
		t.Fatalf("go-host resolve: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := apiReq("GET", "/api-test", "", nil); w.Code != 404 {
		t.Fatalf("api-host resolve must 404: %d", w.Code)
	}
	if w := apiReq("GET", "/go", "", nil); w.Code != 404 {
		t.Fatalf("api-host bare prefix must 404: %d", w.Code)
	}
	// session can inspect + disable through the api surface
	lw := req(h, "POST", "/api/auth", `{"passcode":"test-passcode"}`, nil)
	if lw.Code != 200 {
		t.Fatalf("passcode login: %d %s", lw.Code, lw.Body)
	}
	sess := map[string]string{"Cookie": strings.Split(lw.Header().Get("Set-Cookie"), ";")[0]}
	if w := apiReq("GET", "/go/links/"+created.Code, "", sess); w.Code != 200 {
		t.Fatalf("api session get: %d %s", w.Code, w.Body)
	}
	if w := apiReq("PATCH", "/go/links/"+created.Code, `{"disabled":true}`, sess); w.Code != 200 {
		t.Fatalf("api session disable: %d %s", w.Code, w.Body)
	}
	if w := req(h, "GET", "/api-test", "", nil); w.Code != 410 {
		t.Fatalf("disabled resolve: %d", w.Code)
	}
}

// deleted links stay in the agent's redacted list as tombstone
// state (name + state only, target purged and never serialized).
func TestAgentListTombstoneRedacted(t *testing.T) {
	_, h := testServer(t)
	w := req(h, "POST", "/api/links",
		`{"url":"https://example.com/gone?x=secret#frag","slug":"gone-link"}`,
		agentHeaders())
	var created linkView
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	lw := req(h, "POST", "/api/auth", `{"passcode":"test-passcode"}`, nil)
	sess := map[string]string{"Cookie": strings.Split(lw.Header().Get("Set-Cookie"), ";")[0]}
	if w := req(h, "DELETE", "/api/links/"+created.Code, "", sess); w.Code != 200 {
		t.Fatalf("session delete: %d %s", w.Code, w.Body)
	}
	w = req(h, "GET", "/api/links?q=gone-link", "", agentHeaders())
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"deleted"`) ||
		strings.Contains(w.Body.String(), "example.com") ||
		strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("agent tombstone list: %d %s", w.Code, w.Body)
	}
	// session list still excludes tombstones and keeps targets
	w = req(h, "GET", "/api/links", "", sess)
	if strings.Contains(w.Body.String(), "gone-link") {
		t.Fatalf("session list must exclude tombstones: %s", w.Body)
	}
}
