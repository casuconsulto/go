package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// minimal cbor encoder for the synthetic authenticator
func cborHead(major byte, arg uint64) []byte {
	switch {
	case arg < 24:
		return []byte{major<<5 | byte(arg)}
	case arg < 256:
		return []byte{major<<5 | 24, byte(arg)}
	default:
		b := make([]byte, 3)
		b[0] = major<<5 | 25
		binary.BigEndian.PutUint16(b[1:], uint16(arg))
		return b
	}
}
func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte { return append(cborHead(3, uint64(len(s))), s...) }
func cborMap(pairs ...[]byte) []byte {
	out := cborHead(5, uint64(len(pairs)/2))
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

type syntheticAuth struct {
	key    *ecdsa.PrivateKey
	credID []byte
	rp     string
}

func newSyntheticAuth(t *testing.T, rp string) *syntheticAuth {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &syntheticAuth{key: key, credID: []byte("synthetic-cred-1"), rp: rp}
}

func (sa *syntheticAuth) authData(counter uint32, attested bool) []byte {
	rpHash := sha256.Sum256([]byte(sa.rp))
	flags := byte(0x01 | 0x04) // UP | UV
	if attested {
		flags |= 0x40
	}
	out := append([]byte(nil), rpHash[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], counter)
	out = append(out, c[:]...)
	if attested {
		out = append(out, make([]byte, 16)...) // aaguid
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(sa.credID)))
		out = append(out, l[:]...)
		out = append(out, sa.credID...)
		cose := cborMap(
			cborInt(1), cborInt(2),
			cborInt(3), cborInt(-7),
			cborInt(-1), cborInt(1),
			cborInt(-2), cborBytes(pad32(sa.key.PublicKey.X.Bytes())),
			cborInt(-3), cborBytes(pad32(sa.key.PublicKey.Y.Bytes())),
		)
		out = append(out, cose...)
	}
	return out
}

func clientDataJSON(typ, challengeB64, origin string) []byte {
	b, _ := json.Marshal(map[string]string{
		"type": typ, "challenge": challengeB64, "origin": origin,
	})
	return b
}

func TestPasskeyRegisterLoginCeremony(t *testing.T) {
	s, h := testServer(t)
	origin := "https://go.preview.casuconsulto.click"
	rp := "go.preview.casuconsulto.click"
	sa := newSyntheticAuth(t, rp)

	// session via passcode (enrollment is session-only)
	w := req(h, "POST", "/api/auth", `{"passcode":"test-passcode"}`, nil)
	sess := map[string]string{
		"Cookie": strings.Split(w.Header().Get("Set-Cookie"), ";")[0],
		"Origin": origin,
	}
	// register-options refused without session
	if w := req(h, "POST", "/api/auth/passkey",
		`{"action":"register-options"}`, map[string]string{"Origin": origin}); w.Code != 401 {
		t.Fatalf("register-options unauth: %d", w.Code)
	}
	w = req(h, "POST", "/api/auth/passkey", `{"action":"register-options"}`, sess)
	if w.Code != 200 {
		t.Fatalf("register-options: %d %s", w.Code, w.Body)
	}
	var opts struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &opts)
	if opts.RP.ID != rp {
		t.Fatalf("rp id: %q", opts.RP.ID)
	}
	cd := clientDataJSON("webauthn.create", opts.Challenge, origin)
	att := cborMap(
		cborText("fmt"), cborText("none"),
		cborText("attStmt"), cborMap(),
		cborText("authData"), cborBytes(sa.authData(1, true)),
	)
	body, _ := json.Marshal(map[string]any{
		"action": "register", "id": b64urlEncode(sa.credID),
		"response": map[string]string{
			"clientDataJSON":    b64urlEncode(cd),
			"attestationObject": b64urlEncode(att),
		},
	})
	w = req(h, "POST", "/api/auth/passkey", string(body), sess)
	if w.Code != 200 {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	if got := s.auth.store.byRP(rp); len(got) != 1 {
		t.Fatalf("enrolled: %d", len(got))
	}

	// login with a signed assertion
	w = req(h, "POST", "/api/auth/passkey", `{"action":"login-options"}`,
		map[string]string{"Origin": origin})
	_ = json.Unmarshal(w.Body.Bytes(), &opts)
	cd = clientDataJSON("webauthn.get", opts.Challenge, origin)
	ad := sa.authData(2, false)
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte(nil), ad...), cdHash[:]...)
	sigHash := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, sa.key, sigHash[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ = json.Marshal(map[string]any{
		"action": "login", "id": b64urlEncode(sa.credID),
		"response": map[string]string{
			"clientDataJSON":    b64urlEncode(cd),
			"authenticatorData": b64urlEncode(ad),
			"signature":         b64urlEncode(sig),
		},
	})
	w = req(h, "POST", "/api/auth/passkey", string(body),
		map[string]string{"Origin": origin})
	if w.Code != 200 || !strings.Contains(w.Header().Get("Set-Cookie"), "go_session=") {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}

	// replay with same counter is refused (regression)
	w = req(h, "POST", "/api/auth/passkey", string(body),
		map[string]string{"Origin": origin})
	if w.Code != 401 {
		t.Fatalf("counter replay: %d", w.Code)
	}
	// wrong origin refused at the door
	if w := req(h, "POST", "/api/auth/passkey", `{"action":"login-options"}`,
		map[string]string{"Origin": "https://evil.example.com"}); w.Code != 403 {
		t.Fatalf("wrong origin: %d", w.Code)
	}
	// tampered signature refused
	bad := bytes.Clone(sig)
	bad[10] ^= 0xff
	body, _ = json.Marshal(map[string]any{
		"action": "login", "id": b64urlEncode(sa.credID),
		"response": map[string]string{
			"clientDataJSON":    b64urlEncode(cd),
			"authenticatorData": b64urlEncode(sa.authData(3, false)),
			"signature":         b64urlEncode(bad),
		},
	})
	if w := req(h, "POST", "/api/auth/passkey", string(body),
		map[string]string{"Origin": origin}); w.Code != 401 {
		t.Fatalf("bad signature: %d", w.Code)
	}
	_ = http.StatusOK
}

func TestChallengeBinding(t *testing.T) {
	a := &auth{secret: "s"}
	ch := a.mintChallenge("login", "go.preview.casuconsulto.click")
	if !a.challengeOK(ch, "login", "go.preview.casuconsulto.click") {
		t.Fatal("valid challenge refused")
	}
	if a.challengeOK(ch, "register", "go.preview.casuconsulto.click") {
		t.Fatal("challenge crossed purposes")
	}
	if a.challengeOK(ch, "login", "go.casuconsulto.click") {
		t.Fatal("challenge crossed rp")
	}
}
