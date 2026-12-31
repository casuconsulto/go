package main

// unified auth client (spec unified-auth slice 2, cluster E):
// go is an oidc-lite client of https://auth.casuconsulto.click.
// authorization code + PKCE (S256), state + nonce in a signed
// pending cookie, code exchange with the client secret,
// id_token ES256 verified against the IdP jwks, scopes from the
// token response (userinfo confirms principal/username; its
// scope list is estate-wide, so it is only intersected with
// this client's allowed scopes as a fallback). the property
// session is opaque, server-side, 24h, __Host- cookie carrying
// principal + scopes + csrf. the old passcode/passkey login
// and the go_session cookie are gone and never accepted.
// the agent token stays: create + redacted list, by route.
// fail closed: unconfigured client secret = no login, no session.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "__Host-go_session"
	pendingCookieName = "__Host-go_pending"
	scopeCreate       = "go:links:create"
	scopeRead         = "go:links:read"
	scopeManage       = "go:links:manage"
)

var allowedScopes = []string{scopeCreate, scopeRead, scopeManage}

func b64urlEncode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64urlEncode(b)
}

type session struct {
	principal string
	username  string
	scopes    []string
	csrf      string
	exp       time.Time
}

// hasScope: exact or segment-wildcard match; manage implies
// create + read (a manager who cannot read the list they manage
// is a footgun, not a boundary). create never implies manage.
func (s *session) hasScope(want string) bool {
	for _, g := range s.scopes {
		if scopeMatch(g, want) {
			return true
		}
		if g == scopeManage && (want == scopeCreate || want == scopeRead) {
			return true
		}
	}
	return false
}

func scopeMatch(granted, want string) bool {
	if granted == "*:*" {
		return true
	}
	gp, wp := strings.Split(granted, ":"), strings.Split(want, ":")
	if len(gp) != len(wp) {
		return false
	}
	for i := range gp {
		if gp[i] != "*" && gp[i] != wp[i] {
			return false
		}
	}
	return true
}

type auth struct {
	issuer       string // https://auth.casuconsulto.click
	clientID     string // go | go-preview
	clientSecret string
	redirectURI  string
	secret       string // pending-cookie signing (GO_SECRET; falls back to client secret)
	agentToken   string
	httpClient   *http.Client
	now          func() time.Time

	mu       sync.Mutex
	sessions map[string]*session // sha256(token) hex -> session
	jwks     map[string]*ecdsa.PublicKey
	jwksAt   time.Time
}

func (a *auth) configured() bool {
	return a.issuer != "" && a.clientID != "" &&
		a.clientSecret != "" && a.redirectURI != ""
}

func (a *auth) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *auth) client() *http.Client {
	if a.httpClient != nil {
		return a.httpClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (a *auth) signingSecret() string {
	if a.secret != "" {
		return a.secret
	}
	return a.clientSecret
}

func audit(principal, action, outcome string) {
	log.Printf("audit principal=%s action=%s outcome=%s", principal, action, outcome)
}

// --- login redirect -------------------------------------------------

type pending struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Exp      int64  `json:"exp"`
}

func (a *auth) signPending(p pending) string {
	raw, _ := json.Marshal(p)
	payload := b64urlEncode(raw)
	mac := hmac.New(sha256.New, []byte(a.signingSecret()))
	mac.Write([]byte(payload))
	return payload + "." + b64urlEncode(mac.Sum(nil))
}

func (a *auth) readPending(r *http.Request) (pending, bool) {
	var p pending
	c, err := r.Cookie(pendingCookieName)
	if err != nil {
		return p, false
	}
	payload, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return p, false
	}
	mac := hmac.New(sha256.New, []byte(a.signingSecret()))
	mac.Write([]byte(payload))
	if subtle.ConstantTimeCompare([]byte(b64urlEncode(mac.Sum(nil))), []byte(sig)) != 1 {
		return p, false
	}
	raw, err := b64urlDecode(payload)
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return p, false
	}
	if p.State == "" || p.Verifier == "" || a.clock().Unix() > p.Exp {
		return p, false
	}
	return p, true
}

func (s *server) authLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.configured() {
		writeErr(w, 503, "auth not configured")
		return
	}
	if sess := s.auth.sessionFrom(r); sess != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	p := pending{
		State: randToken(24), Nonce: randToken(24),
		Verifier: randToken(48), Exp: a_clock(s).Add(10 * time.Minute).Unix(),
	}
	challenge := sha256.Sum256([]byte(p.Verifier))
	http.SetCookie(w, &http.Cookie{
		Name: pendingCookieName, Value: s.auth.signPending(p), Path: "/",
		MaxAge: 600, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	q := url.Values{
		"client_id":             {s.auth.clientID},
		"redirect_uri":          {s.auth.redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile " + strings.Join(allowedScopes, " ")},
		"state":                 {p.State},
		"nonce":                 {p.Nonce},
		"code_challenge":        {b64urlEncode(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, s.auth.issuer+"/authorize?"+q.Encode(), http.StatusSeeOther)
}

func a_clock(s *server) time.Time { return s.auth.clock() }

// --- callback -------------------------------------------------------

func (s *server) authCallback(w http.ResponseWriter, r *http.Request) {
	if !s.auth.configured() {
		writeErr(w, 503, "auth not configured")
		return
	}
	// pending cookie is single-use: clear it whatever happens
	http.SetCookie(w, &http.Cookie{Name: pendingCookieName, Value: "",
		Path: "/", MaxAge: -1, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode})
	p, ok := s.auth.readPending(r)
	if !ok || subtle.ConstantTimeCompare(
		[]byte(r.URL.Query().Get("state")), []byte(p.State)) != 1 {
		audit("-", "login", "bad-state")
		writeErr(w, 401, "login state mismatch")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		audit("-", "login", "idp-error:"+e)
		writeErr(w, 401, "login refused by identity provider")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		writeErr(w, 401, "missing code")
		return
	}
	sess, err := s.auth.exchange(r, code, p)
	if err != nil {
		audit("-", "login", "exchange-failed")
		writeErr(w, 401, "login failed")
		return
	}
	if len(sess.scopes) == 0 {
		audit(sess.principal, "login", "no-go-scope")
		writeErr(w, 403, "no go scope granted")
		return
	}
	token := s.auth.createSession(sess)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: token, Path: "/",
		MaxAge: 24 * 3600, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode,
	})
	// old passcode cookie: clear it, never accept it
	http.SetCookie(w, &http.Cookie{Name: "go_session", Value: "",
		Path: "/", MaxAge: -1, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode})
	audit(sess.principal, "login", "ok scopes="+strings.Join(sess.scopes, ","))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *auth) exchange(r *http.Request, code string, p pending) (*session, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.redirectURI},
		"client_id":     {a.clientID},
		"client_secret": {a.clientSecret},
		"code_verifier": {p.Verifier},
	}
	req, err := http.NewRequestWithContext(r.Context(), "POST",
		a.issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := a.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		Scope       string `json:"scope"`
	}
	if res.StatusCode != 200 ||
		json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tok) != nil ||
		tok.AccessToken == "" || tok.IDToken == "" {
		return nil, errors.New("token exchange refused")
	}
	claims, err := a.verifyIDToken(r, tok.IDToken, p.Nonce)
	if err != nil {
		return nil, err
	}
	// userinfo: principal + username confirmation
	ureq, err := http.NewRequestWithContext(r.Context(), "GET",
		a.issuer+"/userinfo", nil)
	if err != nil {
		return nil, err
	}
	ureq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	ures, err := a.client().Do(ureq)
	if err != nil {
		return nil, err
	}
	defer ures.Body.Close()
	var ui struct {
		Sub               string   `json:"sub"`
		PreferredUsername string   `json:"preferred_username"`
		Name              string   `json:"name"`
		Scopes            []string `json:"scopes"`
	}
	if ures.StatusCode != 200 ||
		json.NewDecoder(io.LimitReader(ures.Body, 1<<20)).Decode(&ui) != nil ||
		ui.Sub == "" || ui.Sub != claims.Sub {
		return nil, errors.New("userinfo mismatch")
	}
	username := ui.PreferredUsername
	if username == "" {
		username = claims.PreferredUsername
	}
	scopes := intersectScopes(strings.Fields(tok.Scope))
	if len(scopes) == 0 {
		scopes = intersectScopes(ui.Scopes)
	}
	return &session{
		principal: ui.Sub, username: username, scopes: scopes,
		csrf: randToken(24), exp: a.clock().Add(24 * time.Hour),
	}, nil
}

// intersectScopes keeps only this client's scopes. a *:* grant
// (admin role surfaced via userinfo) expands to the allowed set
// and nothing beyond it.
func intersectScopes(granted []string) []string {
	out := []string{}
	for _, want := range allowedScopes {
		for _, g := range granted {
			if scopeMatch(g, want) {
				out = append(out, want)
				break
			}
		}
	}
	return out
}

type idClaims struct {
	Iss               string `json:"iss"`
	Sub               string `json:"sub"`
	Aud               string `json:"aud"`
	Exp               int64  `json:"exp"`
	Nonce             string `json:"nonce"`
	PreferredUsername string `json:"preferred_username"`
}

func (a *auth) verifyIDToken(r *http.Request, token, wantNonce string) (idClaims, error) {
	var claims idClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("malformed id_token")
	}
	headerRaw, err := b64urlDecode(parts[0])
	if err != nil {
		return claims, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(headerRaw, &header) != nil || header.Alg != "ES256" {
		return claims, errors.New("id_token alg refused")
	}
	key, err := a.jwksKey(r, header.Kid)
	if err != nil {
		return claims, err
	}
	sig, err := b64urlDecode(parts[2])
	if err != nil || len(sig) != 64 {
		return claims, errors.New("bad id_token signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	rr := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, digest[:], rr, ss) {
		return claims, errors.New("id_token signature invalid")
	}
	claimsRaw, err := b64urlDecode(parts[1])
	if err != nil || json.Unmarshal(claimsRaw, &claims) != nil {
		return claims, errors.New("bad id_token claims")
	}
	if claims.Iss != a.issuer || claims.Aud != a.clientID ||
		claims.Sub == "" || claims.Exp <= a.clock().Unix() ||
		(wantNonce != "" && claims.Nonce != wantNonce) {
		return claims, errors.New("id_token claims refused")
	}
	return claims, nil
}

func (a *auth) jwksKey(r *http.Request, kid string) (*ecdsa.PublicKey, error) {
	a.mu.Lock()
	cached, fresh := a.jwks[kid], a.clock().Sub(a.jwksAt) < time.Hour
	a.mu.Unlock()
	if cached != nil && fresh {
		return cached, nil
	}
	req, err := http.NewRequestWithContext(r.Context(), "GET",
		a.issuer+"/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	res, err := a.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if res.StatusCode != 200 ||
		json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil {
		return nil, errors.New("jwks unavailable")
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		xb, err1 := b64urlDecode(k.X)
		yb, err2 := b64urlDecode(k.Y)
		if err1 != nil || err2 != nil {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(),
			X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !elliptic.P256().IsOnCurve(pub.X, pub.Y) {
			continue
		}
		keys[k.Kid] = pub
	}
	a.mu.Lock()
	a.jwks, a.jwksAt = keys, a.clock()
	a.mu.Unlock()
	if key := keys[kid]; key != nil {
		return key, nil
	}
	return nil, errors.New("unknown signing key")
}

// --- property session ------------------------------------------------

func sessionKey(token string) string {
	h := sha256.Sum256([]byte(token))
	return b64urlEncode(h[:])
}

func (a *auth) createSession(sess *session) string {
	token := randToken(32)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessions == nil {
		a.sessions = map[string]*session{}
	}
	// opportunistic sweep so the map stays bounded
	now := a.clock()
	for k, v := range a.sessions {
		if now.After(v.exp) {
			delete(a.sessions, k)
		}
	}
	a.sessions[sessionKey(token)] = sess
	return token
}

// sessionFrom reads ONLY the __Host- cookie. the old go_session
// passcode cookie is never accepted.
func (a *auth) sessionFrom(r *http.Request) *session {
	if !a.configured() {
		return nil
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sess := a.sessions[sessionKey(c.Value)]
	if sess == nil || a.clock().After(sess.exp) {
		return nil
	}
	return sess
}

func (a *auth) destroySession(r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return
	}
	a.mu.Lock()
	delete(a.sessions, sessionKey(c.Value))
	a.mu.Unlock()
}

func (a *auth) csrfOK(r *http.Request, sess *session) bool {
	got := r.Header.Get("X-CSRF-Token")
	return got != "" &&
		subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrf)) == 1
}

// requireScope gates a management handler: configured, logged
// in, holding scope, and (for mutations) csrf. denials audited.
func (s *server) requireScope(w http.ResponseWriter, r *http.Request, scope string) (*session, bool) {
	if !s.auth.configured() {
		writeErr(w, 503, "auth not configured")
		return nil, false
	}
	sess := s.auth.sessionFrom(r)
	if sess == nil {
		writeErr(w, 401, "login required")
		return nil, false
	}
	if !sess.hasScope(scope) {
		audit(sess.principal, scope, "denied")
		writeErr(w, 403, "missing scope "+scope)
		return nil, false
	}
	if r.Method != http.MethodGet && !s.auth.csrfOK(r, sess) {
		audit(sess.principal, scope, "csrf-denied")
		writeErr(w, 403, "csrf token required")
		return nil, false
	}
	return sess, true
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// agentOK: bearer token, constant-time, fail closed when unset.
// scope is enforced by route: POST /api/links (create, redacted
// response) and GET /api/links (redacted rows) accept it; inspect,
// edit, disable, delete stay session + scope only.
func (a *auth) agentOK(r *http.Request) bool {
	if a.agentToken == "" {
		return false
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if got == "" || got == r.Header.Get("Authorization") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(a.agentToken)) == 1
}
