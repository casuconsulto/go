// go — oz's url minifier at go.casuconsulto.click.
//
// every link gets a generated 8-char base62 code (la.playa pattern)
// plus an optional custom slug alias; both forms resolve to the same
// destination and share state. creation and management are oz-only
// (per-host passkey + passcode, or an agent token scoped to
// create + redacted list);
// resolving is public. targets are stored byte-exact so query and
// fragment payloads round-trip untouched into the 302 Location.
package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed public
var publicFS embed.FS

type server struct {
	store      *store
	auth       *auth
	tokenFile  string
	limiter    *rateLimiter
	publicBase string // canonical resolve base for link urls
	apiPrefix  string // api-host prefix (/go, /go-preview); "" = none
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	host := envOr("HOST", "127.0.0.1")
	port := envOr("PORT", "8153")
	dbPath := envOr("GO_DB", "data/go.db")
	if dir := filepath.Dir(dbPath); dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	st, err := openStore(dbPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.close()

	authPath := envOr("GO_AUTH_STORE", "data/passkeys.json")
	astore, aerr := loadAuthStore(authPath)
	if aerr != nil {
		log.Printf("auth store: %v (management fails closed)", aerr)
	}
	origins := originAllowlist(envOr("GO_ORIGINS",
		"https://go.preview.casuconsulto.click,https://go.casuconsulto.click"))
	s := &server{
		store: st,
		auth: &auth{
			secret:       os.Getenv("GO_SECRET"),
			passcodeHash: os.Getenv("CASU_UI_PASSCODE_HASH"),
			agentToken:   os.Getenv("GO_AGENT_TOKEN"),
			origins:      origins,
			store:        astore,
			storeErr:     aerr,
		},
		tokenFile:  envOr("GO_TOKEN_FILE", ".deploy-token"),
		limiter:    newRateLimiter(),
		publicBase: strings.TrimSuffix(os.Getenv("GO_PUBLIC_BASE"), "/"),
		apiPrefix:  envOr("GO_API_PREFIX", "/go"),
	}
	if s.apiPrefix != "/go" && s.apiPrefix != "/go-preview" {
		log.Fatalf("GO_API_PREFIX must be /go or /go-preview, got %q", s.apiPrefix)
	}

	mux := s.routes()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().Unix())
	var active atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active.Add(1)
		defer func() {
			active.Add(-1)
			lastActivity.Store(time.Now().Unix())
		}()
		securityHeaders(w)
		mux.ServeHTTP(w, r)
	})
	if idle := os.Getenv("GO_IDLE_EXIT_SECONDS"); idle != "" {
		if secs, err := strconv.Atoi(idle); err == nil && secs > 0 {
			go func() {
				for range time.Tick(20 * time.Second) {
					if active.Load() == 0 &&
						time.Now().Unix()-lastActivity.Load() > int64(secs) {
						log.Printf("idle %ds, exiting", secs)
						os.Exit(0)
					}
				}
			}()
		}
	}
	var ln net.Listener
	if os.Getenv("LISTEN_FDS") != "" {
		ln, err = net.FileListener(os.NewFile(3, "systemd-socket"))
	} else {
		ln, err = net.Listen("tcp", fmt.Sprintf("%s:%s", host, port))
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("go listening on %s", ln.Addr())
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}

// routes is the whole surface: management page + resolve on the
// go host, and the same management handlers under the api-host
// prefix (api.casuconsulto.click/go/... canonical,
// /go-preview/... preview; caddy routes the prefix here with no
// strip, estate pattern). the api surface is an adapter over the
// same handlers/core — same auth scoping (agent token create +
// list-redacted by route, everything else oz session), same validation, rate
// limits, tombstones. resolve deliberately does not live on the
// api host: short links resolve on the go host only.
func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /.deploy-token", s.deployToken)
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
	})
	// auth
	mux.HandleFunc("GET /login", s.page)
	mux.HandleFunc("GET /api/auth", s.authStatus)
	mux.HandleFunc("POST /api/auth", s.passcodeLogin)
	mux.HandleFunc("POST /api/auth/logout", s.logout)
	mux.HandleFunc("POST /api/auth/passkey", s.passkey)
	// management api (session; agent token create + list-redacted)
	mux.HandleFunc("POST /api/links", s.createLink)
	mux.HandleFunc("GET /api/links", s.listLinks)
	mux.HandleFunc("GET /api/links/{code}", s.getLink)
	mux.HandleFunc("PATCH /api/links/{code}", s.updateLink)
	mux.HandleFunc("DELETE /api/links/{code}", s.deleteLink)
	// api-host surface: same handlers, estate prefix, no resolve
	if s.apiPrefix != "" {
		p := s.apiPrefix
		mux.HandleFunc("GET "+p+"/healthz", s.healthz)
		mux.HandleFunc("GET "+p+"/api/auth", s.authStatus)
		mux.HandleFunc("POST "+p+"/links", s.createLink)
		mux.HandleFunc("GET "+p+"/links", s.listLinks)
		mux.HandleFunc("GET "+p+"/links/{code}", s.getLink)
		mux.HandleFunc("PATCH "+p+"/links/{code}", s.updateLink)
		mux.HandleFunc("DELETE "+p+"/links/{code}", s.deleteLink)
	}
	// static assets + management page
	sub, err := fs.Sub(publicFS, "public")
	if err != nil {
		log.Fatal(err)
	}
	files := http.FileServer(http.FS(sub))
	for _, p := range []string{"/app.js", "/styles.css", "/themes.css",
		"/fonts.css", "/og.png", "/favicon.svg", "/manifest.webmanifest"} {
		mux.Handle("GET "+p, files)
	}
	mux.Handle("GET /fonts/", files)
	mux.Handle("GET /assets/", http.StripPrefix("/assets", files))
	mux.HandleFunc("GET /{$}", s.page)
	// public resolve: one segment, code or slug
	mux.HandleFunc("GET /{name}", s.resolve) // GET patterns also serve HEAD
	return mux
}

func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"ok": true, "service": "go",
		"auth_configured": s.auth.configured(),
	})
}

func (s *server) deployToken(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(s.tokenFile)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(b)
}

// page serves the single management/login page; app.js renders the
// right pane from session state. unauthenticated root goes to login.
func (s *server) page(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" && !s.auth.sessionOK(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	b, err := publicFS.ReadFile("public/index.html")
	if err != nil {
		http.Error(w, "missing page", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

// --- rate limiting: in-memory buckets, ips never logged or stored ---

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: map[string][]time.Time{}}
}

func (l *rateLimiter) allow(key string, limit int, window time.Duration) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-window)
	kept := l.buckets[key][:0]
	for _, t := range l.buckets[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		l.buckets[key] = kept
		return false
	}
	l.buckets[key] = append(kept, now)
	if len(l.buckets) > 10000 { // bound memory under spray
		l.buckets = map[string][]time.Time{key: l.buckets[key]}
	}
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	return host
}

// --- resolve ---

func (s *server) resolve(w http.ResponseWriter, r *http.Request) {
	if r.Host == "api.casuconsulto.click" {
		// api host carries api routes only; resolve lives on the
		// go host. never an open redirector here.
		writeErr(w, 404, "no such route")
		return
	}
	name := r.PathValue("name")
	if reserved[strings.ToLower(name)] || strings.Contains(name, ".") {
		http.NotFound(w, r)
		return
	}
	if !s.limiter.allow("resolve:"+clientIP(r), 240, time.Minute) {
		writeErr(w, 429, "slow down")
		return
	}
	l, err := s.store.byName(name)
	if err == errNotFound {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(404)
		_, _ = w.Write([]byte("no such link\n"))
		return
	}
	if err != nil {
		writeErr(w, 500, "store error")
		return
	}
	if l.Disabled || (l.ExpiresAt > 0 && time.Now().Unix() > l.ExpiresAt) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(410)
		_, _ = w.Write([]byte("this link is off\n"))
		return
	}
	if r.Method == http.MethodGet {
		s.store.recordHit(l.ID)
	}
	// 302 so destinations stay editable; Location is the stored
	// string byte-exact, fragment included.
	w.Header().Set("Location", l.URL)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
}

// --- management api ---

type linkView struct {
	Code      string `json:"code"`
	Slug      string `json:"slug,omitempty"`
	URL       string `json:"url"`
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
	Disabled  bool   `json:"disabled"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Hits      int64  `json:"hits"`
	LastHitAt int64  `json:"last_hit_at,omitempty"`
	IDURL     string `json:"id_url"`
	SlugURL   string `json:"slug_url,omitempty"`
}

func (s *server) view(r *http.Request, l *link) linkView {
	base := s.publicBase
	if base == "" {
		base = "https://" + r.Host
		if !isHTTPS(r) {
			base = "http://" + r.Host
		}
	}
	v := linkView{
		Code: l.Code, Slug: l.Slug, URL: l.URL, CreatedAt: l.CreatedAt,
		CreatedBy: l.CreatedBy, Disabled: l.Disabled, ExpiresAt: l.ExpiresAt,
		Hits: l.Hits, LastHitAt: l.LastHitAt,
		IDURL: base + "/" + l.Code,
	}
	if l.Slug != "" {
		v.SlugURL = base + "/" + l.Slug
	}
	return v
}

// redactedLinkView is everything the agent token may read back:
// codes, both short urls, state, clicks — never the target, not
// even its host. enforcement is here, server-side: this struct
// has no field a target could serialize into.
type redactedLinkView struct {
	Code      string `json:"code"`
	Slug      string `json:"slug,omitempty"`
	State     string `json:"state"` // active|disabled|expired|deleted
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
	Disabled  bool   `json:"disabled"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	DeletedAt int64  `json:"deleted_at,omitempty"`
	Hits      int64  `json:"hits"`
	LastHitAt int64  `json:"last_hit_at,omitempty"`
	IDURL     string `json:"id_url"`
	SlugURL   string `json:"slug_url,omitempty"`
	Redacted  bool   `json:"redacted"`
}

func (s *server) viewRedacted(r *http.Request, l *link) redactedLinkView {
	full := s.view(r, l)
	state := "active"
	switch {
	case l.DeletedAt > 0:
		state = "deleted"
	case l.Disabled:
		state = "disabled"
	case l.ExpiresAt > 0 && l.ExpiresAt <= time.Now().Unix():
		state = "expired"
	}
	return redactedLinkView{
		Code: l.Code, Slug: l.Slug, State: state,
		CreatedAt: l.CreatedAt, CreatedBy: l.CreatedBy,
		Disabled: l.Disabled, ExpiresAt: l.ExpiresAt,
		DeletedAt: l.DeletedAt, Hits: l.Hits, LastHitAt: l.LastHitAt,
		IDURL: full.IDURL, SlugURL: full.SlugURL, Redacted: true,
	}
}

// requireSession gates management; cookie posts need same-origin.
func (s *server) requireSession(w http.ResponseWriter, r *http.Request) bool {
	if !s.auth.configured() {
		writeErr(w, 503, "auth not configured")
		return false
	}
	if !s.auth.sessionOK(r) {
		writeErr(w, 401, "login required")
		return false
	}
	if r.Method != http.MethodGet {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, _, ok := s.auth.rpFor(r); !ok {
				writeErr(w, 403, "bad origin")
				return false
			}
		}
	}
	return true
}

type createReq struct {
	URL       string `json:"url"`
	Slug      string `json:"slug"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *server) createLink(w http.ResponseWriter, r *http.Request) {
	by := ""
	if s.auth.agentOK(r) {
		by = "agent"
	} else if s.requireSession(w, r) {
		by = "oz"
	} else {
		return
	}
	if !s.limiter.allow("create:"+clientIP(r), 60, time.Minute) {
		writeErr(w, 429, "slow down")
		return
	}
	var req createReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	raw := strings.TrimSpace(req.URL)
	if err := validateTarget(raw); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := validateSlug(slug); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.ExpiresAt > 0 && req.ExpiresAt < time.Now().Unix() {
		writeErr(w, 400, "expiry is in the past")
		return
	}
	l, err := s.store.create(raw, slug, by, req.ExpiresAt)
	if err == errNameTaken {
		writeErr(w, 409, "that slug is taken")
		return
	}
	if err != nil {
		writeErr(w, 500, "store error")
		return
	}
	if by == "agent" {
		// agent scope never reads a target back, not even the one
		// it just submitted: codes + short urls only.
		writeJSON(w, 201, s.viewRedacted(r, l))
		return
	}
	writeJSON(w, 201, s.view(r, l))
}

// listLinks: oz session gets full rows (targets included, it is
// his ui); the agent token gets redacted rows only. search q
// matches code/slug for the agent, code/slug/url for the session.
func (s *server) listLinks(w http.ResponseWriter, r *http.Request) {
	if s.auth.configured() && s.auth.sessionOK(r) {
		links, err := s.store.list(r.URL.Query().Get("q"), 200)
		if err != nil {
			writeErr(w, 500, "store error")
			return
		}
		out := []linkView{}
		for _, l := range links {
			out = append(out, s.view(r, l))
		}
		writeJSON(w, 200, map[string]any{"links": out})
		return
	}
	if s.auth.agentOK(r) {
		links, err := s.store.listRedacted(r.URL.Query().Get("q"), 200)
		if err != nil {
			writeErr(w, 500, "store error")
			return
		}
		out := []redactedLinkView{}
		for _, l := range links {
			out = append(out, s.viewRedacted(r, l))
		}
		writeJSON(w, 200, map[string]any{"links": out, "redacted": true})
		return
	}
	s.requireSession(w, r) // writes the refusal
}

// getLink inspects one link by code or slug, target included.
// session only: the agent token's read is the redacted list.
func (s *server) getLink(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	l, err := s.store.byName(r.PathValue("code"))
	if err == errNotFound {
		writeErr(w, 404, "no such link")
		return
	}
	if err != nil {
		writeErr(w, 500, "store error")
		return
	}
	writeJSON(w, 200, s.view(r, l))
}

type updateReq struct {
	URL       *string `json:"url"`
	Slug      *string `json:"slug"`
	Disabled  *bool   `json:"disabled"`
	ExpiresAt *int64  `json:"expires_at"`
}

func (s *server) updateLink(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	var req updateReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	raw := ""
	if req.URL != nil {
		raw = strings.TrimSpace(*req.URL)
		if err := validateTarget(raw); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	slugSet := req.Slug != nil
	slug := ""
	if slugSet {
		slug = strings.ToLower(strings.TrimSpace(*req.Slug))
		if err := validateSlug(slug); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	expSet := req.ExpiresAt != nil
	var exp int64
	if expSet {
		exp = *req.ExpiresAt
	}
	l, err := s.store.update(r.PathValue("code"), raw, slugSet, slug,
		req.Disabled, expSet, exp)
	if err == errNotFound {
		writeErr(w, 404, "no such link")
		return
	}
	if err == errNameTaken {
		writeErr(w, 409, "that slug is taken")
		return
	}
	if err != nil {
		writeErr(w, 500, "store error")
		return
	}
	writeJSON(w, 200, s.view(r, l))
}

func (s *server) deleteLink(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	err := s.store.delete(r.PathValue("code"))
	if err == errNotFound {
		writeErr(w, 404, "no such link")
		return
	}
	if err != nil {
		writeErr(w, 500, "store error")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// --- auth endpoints ---

func (s *server) authStatus(w http.ResponseWriter, r *http.Request) {
	enrolled := map[string]int{}
	if s.auth.store != nil {
		s.auth.store.mu.Lock()
		for _, c := range s.auth.store.creds {
			enrolled[c.RP]++
		}
		s.auth.store.mu.Unlock()
	}
	writeJSON(w, 200, map[string]any{
		"configured":     s.auth.configured(),
		"enrolled_by_rp": enrolled,
		"rp_id":          "per-host",
		"logged_in":      s.auth.sessionOK(r),
	})
}

func (s *server) passcodeLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.configured() {
		writeErr(w, 503, "auth not configured")
		return
	}
	if !s.limiter.allow("passcode:"+clientIP(r), 10, 5*time.Minute) {
		writeErr(w, 429, "too many tries")
		return
	}
	var req struct {
		Passcode string `json:"passcode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if !s.auth.passcodeOK(req.Passcode) {
		writeErr(w, 401, "wrong passcode")
		return
	}
	s.auth.setSession(w, r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "go_session", Value: "",
		Path: "/", MaxAge: -1, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r)})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type passkeyReq struct {
	Action     string `json:"action"`
	ID         string `json:"id"`
	RawID      string `json:"rawId"`
	Response   struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
	} `json:"response"`
	Transports []string `json:"transports"`
}

func (s *server) passkey(w http.ResponseWriter, r *http.Request) {
	if !s.auth.configured() {
		writeErr(w, 503, "auth not configured")
		return
	}
	origin, rp, ok := s.auth.rpFor(r)
	if !ok {
		writeErr(w, 403, "unknown origin")
		return
	}
	var req passkeyReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	switch req.Action {
	case "login-options":
		writeJSON(w, 200, map[string]any{
			"challenge":        b64urlEncode([]byte(s.auth.mintChallenge("login", rp))),
			"rpId":             rp,
			"allowCredentials": []any{},
			"userVerification": "preferred",
			"timeout":          120000,
		})
	case "register-options":
		if !s.auth.sessionOK(r) {
			writeErr(w, 401, "login required to enroll")
			return
		}
		exclude := []any{}
		for _, c := range s.auth.store.byRP(rp) {
			tr := c.Transports
			if len(tr) == 0 {
				tr = []string{"internal", "hybrid"}
			}
			exclude = append(exclude, map[string]any{
				"type": "public-key", "id": c.ID, "transports": tr})
		}
		writeJSON(w, 200, map[string]any{
			"challenge": b64urlEncode([]byte(s.auth.mintChallenge("register", rp))),
			"rp":        map[string]string{"id": rp, "name": rp},
			"user": map[string]string{
				"id":          b64urlEncode(userHandle(rp)),
				"name":        "oz@" + rp,
				"displayName": "oz@" + rp,
			},
			"pubKeyCredParams": []map[string]any{
				{"type": "public-key", "alg": -7},
				{"type": "public-key", "alg": -8},
				{"type": "public-key", "alg": -257},
			},
			"authenticatorSelection": map[string]any{
				"residentKey": "required", "requireResidentKey": true,
				"userVerification": "preferred",
			},
			"excludeCredentials": exclude,
			"attestation":        "none",
			"timeout":            120000,
		})
	case "register":
		if !s.auth.sessionOK(r) {
			writeErr(w, 401, "login required to enroll")
			return
		}
		if err := s.passkeyRegister(origin, rp, req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	case "login":
		if !s.limiter.allow("passkey:"+clientIP(r), 20, 5*time.Minute) {
			writeErr(w, 429, "too many tries")
			return
		}
		if err := s.passkeyLogin(origin, rp, req); err != nil {
			writeErr(w, 401, err.Error())
			return
		}
		s.auth.setSession(w, r)
		writeJSON(w, 200, map[string]bool{"ok": true})
	case "list":
		if !s.auth.sessionOK(r) {
			writeErr(w, 401, "login required")
			return
		}
		out := []map[string]any{}
		for _, c := range s.auth.store.byRP(rp) {
			out = append(out, map[string]any{
				"id": c.ID, "created_at": c.CreatedAt})
		}
		writeJSON(w, 200, map[string]any{"credentials": out, "rp": rp})
	case "remove":
		if !s.auth.sessionOK(r) {
			writeErr(w, 401, "login required")
			return
		}
		if !s.auth.store.remove(rp, req.ID) {
			writeErr(w, 404, "no such credential")
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	default:
		writeErr(w, 400, "unknown action")
	}
}

func (s *server) passkeyRegister(origin, rp string, req passkeyReq) error {
	cdRaw, err := b64urlDecode(req.Response.ClientDataJSON)
	if err != nil {
		return errors.New("bad clientDataJSON encoding")
	}
	if err := s.auth.checkClientData(cdRaw, "webauthn.create", "register", origin, rp); err != nil {
		return err
	}
	attRaw, err := b64urlDecode(req.Response.AttestationObject)
	if err != nil {
		return errors.New("bad attestationObject encoding")
	}
	v, err := cborDecode(attRaw)
	if err != nil {
		return err
	}
	m, ok := v.(map[any]any)
	if !ok {
		return errors.New("attestation is not a map")
	}
	if fmt, _ := m["fmt"].(string); fmt != "none" {
		return errors.New("only attestation none is accepted")
	}
	authDataRaw, _ := m["authData"].([]byte)
	ad, err := parseAuthData(authDataRaw)
	if err != nil {
		return err
	}
	if err := checkAuthData(ad, rp); err != nil {
		return err
	}
	if ad.credID == nil || ad.publicKey == nil {
		return errors.New("no attested credential")
	}
	sk, err := storedFromKey(ad.publicKey, ad.alg)
	if err != nil {
		return err
	}
	tr := req.Transports
	if len(tr) == 0 {
		tr = []string{"internal", "hybrid"}
	}
	return s.auth.store.add(credential{
		ID: b64urlEncode(ad.credID), RP: rp, Key: sk,
		Counter: ad.counter, Transports: tr, CreatedAt: time.Now().Unix(),
	})
}

func (s *server) passkeyLogin(origin, rp string, req passkeyReq) error {
	cred := s.auth.store.find(rp, req.ID)
	if cred == nil {
		return errors.New("unknown credential")
	}
	cdRaw, err := b64urlDecode(req.Response.ClientDataJSON)
	if err != nil {
		return errors.New("bad clientDataJSON encoding")
	}
	if err := s.auth.checkClientData(cdRaw, "webauthn.get", "login", origin, rp); err != nil {
		return err
	}
	adRaw, err := b64urlDecode(req.Response.AuthenticatorData)
	if err != nil {
		return errors.New("bad authenticatorData encoding")
	}
	ad, err := parseAuthData(adRaw)
	if err != nil {
		return err
	}
	if err := checkAuthData(ad, rp); err != nil {
		return err
	}
	sig, err := b64urlDecode(req.Response.Signature)
	if err != nil {
		return errors.New("bad signature encoding")
	}
	pub, err := keyFromStored(cred.Key)
	if err != nil {
		return err
	}
	cdHash := sha256Of(cdRaw)
	signed := append(append([]byte(nil), adRaw...), cdHash...)
	if err := verifySignature(pub, cred.Key.Alg, signed, sig); err != nil {
		return err
	}
	if ad.counter > 0 && cred.Counter > 0 && ad.counter <= cred.Counter {
		return errors.New("counter regression refused")
	}
	if ad.counter > cred.Counter {
		s.auth.store.setCounter(rp, cred.ID, ad.counter)
	}
	return nil
}
