package main

// auth follows casu kb/auth.md: rp is the property host itself
// (never a shared apex), residentKey required, transports
// [internal, hybrid], passcode bootstrap/fallback, enrollment
// session-only, fail closed when unconfigured. the agent token is
// self-minted, scoped by route to link creation + redacted list.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

func b64urlEncode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

type credential struct {
	ID         string    `json:"id"` // base64url credential id
	RP         string    `json:"rp"`
	Key        storedKey `json:"key"`
	Counter    uint32    `json:"counter"`
	Transports []string  `json:"transports,omitempty"`
	CreatedAt  int64     `json:"created_at"`
}

type authStore struct {
	mu    sync.Mutex
	path  string
	creds []credential
}

func loadAuthStore(path string) (*authStore, error) {
	a := &authStore{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a.creds); err != nil {
		// corrupt store fails closed, never overwritten
		return nil, fmt.Errorf("auth store corrupt: %w", err)
	}
	return a, nil
}

func (a *authStore) save() error {
	b, err := json.MarshalIndent(a.creds, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.path)
}

func (a *authStore) byRP(rp string) []credential {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []credential{}
	for _, c := range a.creds {
		if c.RP == rp {
			out = append(out, c)
		}
	}
	return out
}

func (a *authStore) find(rp, id string) *credential {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.creds {
		if a.creds[i].RP == rp && a.creds[i].ID == id {
			return &a.creds[i]
		}
	}
	return nil
}

func (a *authStore) add(c credential) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.creds {
		if e.RP == c.RP && e.ID == c.ID {
			return errors.New("credential already enrolled")
		}
	}
	a.creds = append(a.creds, c)
	return a.save()
}

func (a *authStore) remove(rp, id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, c := range a.creds {
		if c.RP == rp && c.ID == id {
			a.creds = append(a.creds[:i], a.creds[i+1:]...)
			_ = a.save()
			return true
		}
	}
	return false
}

func (a *authStore) setCounter(rp, id string, counter uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.creds {
		if a.creds[i].RP == rp && a.creds[i].ID == id {
			a.creds[i].Counter = counter
			_ = a.save()
			return
		}
	}
}

type auth struct {
	secret       string
	passcodeHash string // sha256 hex of the passcode
	agentToken   string
	origins      map[string]string // origin -> rp host
	store        *authStore
	storeErr     error
}

func (a *auth) configured() bool {
	return a.secret != "" && a.passcodeHash != "" && a.storeErr == nil
}

// rpFor derives the rp from the request Origin, allowlisted. the rp
// is never taken from client-supplied fields.
func (a *auth) rpFor(r *http.Request) (origin, rp string, ok bool) {
	origin = r.Header.Get("Origin")
	rp, ok = a.origins[origin]
	return origin, rp, ok
}

// --- session cookie: hmac-signed expiry, 24h ---

func (a *auth) sessionValue() string {
	exp := time.Now().Add(24 * time.Hour).Unix()
	payload := "oz." + strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, []byte(a.secret))
	mac.Write([]byte(payload))
	return payload + "." + b64urlEncode(mac.Sum(nil))
}

func (a *auth) sessionOK(r *http.Request) bool {
	if !a.configured() {
		return false
	}
	c, err := r.Cookie("go_session")
	if err != nil {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || parts[0] != "oz" {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	mac := hmac.New(sha256.New, []byte(a.secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := b64urlEncode(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(want), []byte(parts[2])) == 1
}

func (a *auth) setSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "go_session", Value: a.sessionValue(), Path: "/",
		MaxAge: 24 * 3600, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: isHTTPS(r),
	})
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// agentOK: bearer token, constant-time, fail closed when unset.
// scope is enforced by route: POST /api/links (create, redacted
// response) and GET /api/links (redacted rows) accept it; inspect,
// edit, disable, delete stay oz-session only.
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

func (a *auth) passcodeOK(code string) bool {
	if a.passcodeHash == "" || code == "" {
		return false
	}
	h := sha256.Sum256([]byte(code))
	return subtle.ConstantTimeCompare(
		[]byte(hex.EncodeToString(h[:])), []byte(strings.ToLower(a.passcodeHash))) == 1
}

// --- stateless challenge: hmac over purpose|rp|expiry|nonce ---

func (a *auth) mintChallenge(purpose, rp string) string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	exp := time.Now().Add(5 * time.Minute).Unix()
	payload := purpose + "|" + rp + "|" + strconv.FormatInt(exp, 10) +
		"|" + b64urlEncode(nonce[:])
	mac := hmac.New(sha256.New, []byte(a.secret))
	mac.Write([]byte(payload))
	return payload + "|" + b64urlEncode(mac.Sum(nil))
}

func (a *auth) challengeOK(challenge, purpose, rp string) bool {
	parts := strings.Split(challenge, "|")
	if len(parts) != 5 || parts[0] != purpose || parts[1] != rp {
		return false
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	mac := hmac.New(sha256.New, []byte(a.secret))
	mac.Write([]byte(strings.Join(parts[:4], "|")))
	return subtle.ConstantTimeCompare(
		[]byte(b64urlEncode(mac.Sum(nil))), []byte(parts[4])) == 1
}

// userHandle is stable per rp (dec 26 passkeys-disappearing fix).
func userHandle(rp string) []byte {
	h := sha256.Sum256([]byte("oz:" + rp))
	return h[:16]
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func (a *auth) checkClientData(raw []byte, wantType, purpose, origin, rp string) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("bad clientDataJSON")
	}
	if cd.Type != wantType {
		return errors.New("wrong ceremony type")
	}
	if cd.Origin != origin {
		return errors.New("origin mismatch")
	}
	chal, err := b64urlDecode(cd.Challenge)
	if err != nil || !a.challengeOK(string(chal), purpose, rp) {
		return errors.New("bad or expired challenge")
	}
	return nil
}

func checkAuthData(ad *authData, rp string) error {
	h := sha256.Sum256([]byte(rp))
	if subtle.ConstantTimeCompare(h[:], ad.rpHash) != 1 {
		return errors.New("rp mismatch")
	}
	if !ad.userPresent() {
		return errors.New("user not present")
	}
	return nil
}

// originAllowlist parses GO_ORIGINS (comma-separated origins).
func originAllowlist(raw string) map[string]string {
	out := map[string]string{}
	for _, o := range strings.Split(raw, ",") {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if u, err := url.Parse(o); err == nil && u.Host != "" {
			out[o] = u.Hostname()
		}
	}
	return out
}
