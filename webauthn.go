package main

// minimal webauthn verification, vendored per house practice (no
// shared auth library exists in the estate; each property carries
// its own copy of the kb/auth.md shape). attestation "none" only,
// ES256 / EdDSA / RS256, discoverable credentials, per-host rp.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// --- tiny cbor reader: maps, arrays, strings, bytes, ints, bool/null ---

type cborReader struct {
	b   []byte
	pos int
}

func (r *cborReader) read(n int) ([]byte, error) {
	if r.pos+n > len(r.b) {
		return nil, errors.New("cbor: truncated")
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *cborReader) head() (major byte, arg uint64, err error) {
	b, err := r.read(1)
	if err != nil {
		return 0, 0, err
	}
	major, info := b[0]>>5, b[0]&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		v, err := r.read(1)
		return major, uint64(v[0]), err
	case info == 25:
		v, err := r.read(2)
		return major, uint64(binary.BigEndian.Uint16(v)), err
	case info == 26:
		v, err := r.read(4)
		return major, uint64(binary.BigEndian.Uint32(v)), err
	case info == 27:
		v, err := r.read(8)
		return major, binary.BigEndian.Uint64(v), err
	default:
		return 0, 0, fmt.Errorf("cbor: unsupported additional info %d", info)
	}
}

func (r *cborReader) value() (any, error) {
	major, arg, err := r.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return int64(arg), nil
	case 1:
		return -1 - int64(arg), nil
	case 2:
		v, err := r.read(int(arg))
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), v...), nil
	case 3:
		v, err := r.read(int(arg))
		if err != nil {
			return nil, err
		}
		return string(v), nil
	case 4:
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		out := map[any]any{}
		for i := uint64(0); i < arg; i++ {
			k, err := r.value()
			if err != nil {
				return nil, err
			}
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
		return nil, fmt.Errorf("cbor: unsupported simple %d", arg)
	}
	return nil, fmt.Errorf("cbor: unsupported major %d", major)
}

func cborDecode(b []byte) (any, error) {
	r := &cborReader{b: b}
	return r.value()
}

// --- cose public key ---

func coseKey(m map[any]any) (crypto.PublicKey, int64, error) {
	kty, _ := m[int64(1)].(int64)
	alg, _ := m[int64(3)].(int64)
	switch kty {
	case 2: // EC2
		x, _ := m[int64(-2)].([]byte)
		y, _ := m[int64(-3)].([]byte)
		if len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("cose: bad ec2 coordinates")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(),
			X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, alg, nil
	case 1: // OKP (ed25519)
		x, _ := m[int64(-2)].([]byte)
		if len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("cose: bad okp key")
		}
		return ed25519.PublicKey(x), alg, nil
	case 3: // RSA
		n, _ := m[int64(-1)].([]byte)
		e, _ := m[int64(-2)].([]byte)
		if len(n) == 0 || len(e) == 0 {
			return nil, 0, errors.New("cose: bad rsa key")
		}
		ev := 0
		for _, c := range e {
			ev = ev<<8 | int(c)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}, alg, nil
	}
	return nil, 0, fmt.Errorf("cose: unsupported kty %d", kty)
}

// --- authenticator data ---

type authData struct {
	rpHash    []byte
	flags     byte
	counter   uint32
	credID    []byte // attested credential data, when present
	publicKey crypto.PublicKey
	alg       int64
}

func parseAuthData(b []byte) (*authData, error) {
	if len(b) < 37 {
		return nil, errors.New("authdata too short")
	}
	ad := &authData{rpHash: b[:32], flags: b[32],
		counter: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.flags&0x40 != 0 { // AT: attested credential data
		if len(rest) < 18 {
			return nil, errors.New("authdata: truncated attested data")
		}
		credLen := int(binary.BigEndian.Uint16(rest[16:18]))
		if len(rest) < 18+credLen {
			return nil, errors.New("authdata: truncated credential id")
		}
		ad.credID = append([]byte(nil), rest[18:18+credLen]...)
		v, err := cborDecode(rest[18+credLen:])
		if err != nil {
			return nil, err
		}
		m, ok := v.(map[any]any)
		if !ok {
			return nil, errors.New("authdata: cose key is not a map")
		}
		pub, alg, err := coseKey(m)
		if err != nil {
			return nil, err
		}
		ad.publicKey, ad.alg = pub, alg
	}
	return ad, nil
}

func (ad *authData) userPresent() bool  { return ad.flags&0x01 != 0 }
func (ad *authData) userVerified() bool { return ad.flags&0x04 != 0 }

// verifySignature checks an assertion signature over
// authData || sha256(clientDataJSON) for the stored key type.
func verifySignature(pub crypto.PublicKey, alg int64, signed, sig []byte) error {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(key, h[:], sig) {
			return errors.New("bad signature")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(key, signed, sig) {
			return errors.New("bad signature")
		}
		return nil
	case *rsa.PublicKey:
		h := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], sig)
	}
	return errors.New("unsupported key type")
}

// marshalKey / unmarshalKey persist a credential public key as the
// raw cose map re-encoded by the caller; here we keep the parsed
// form in json-friendly pieces.
type storedKey struct {
	Kty int64  `json:"kty"`
	Alg int64  `json:"alg"`
	X   string `json:"x,omitempty"` // base64url, ec2/okp
	Y   string `json:"y,omitempty"` // base64url, ec2
	N   string `json:"n,omitempty"` // base64url, rsa
	E   int    `json:"e,omitempty"`
}

func keyFromStored(sk storedKey) (crypto.PublicKey, error) {
	switch sk.Kty {
	case 2:
		x, err := b64urlDecode(sk.X)
		if err != nil {
			return nil, err
		}
		y, err := b64urlDecode(sk.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(),
			X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case 1:
		x, err := b64urlDecode(sk.X)
		if err != nil {
			return nil, err
		}
		return ed25519.PublicKey(x), nil
	case 3:
		n, err := b64urlDecode(sk.N)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: sk.E}, nil
	}
	return nil, fmt.Errorf("stored key: unsupported kty %d", sk.Kty)
}

func storedFromKey(pub crypto.PublicKey, alg int64) (storedKey, error) {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return storedKey{Kty: 2, Alg: alg,
			X: b64urlEncode(pad32(key.X.Bytes())),
			Y: b64urlEncode(pad32(key.Y.Bytes()))}, nil
	case ed25519.PublicKey:
		return storedKey{Kty: 1, Alg: alg, X: b64urlEncode(key)}, nil
	case *rsa.PublicKey:
		return storedKey{Kty: 3, Alg: alg,
			N: b64urlEncode(key.N.Bytes()), E: key.E}, nil
	}
	return storedKey{}, errors.New("unsupported key type")
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	return append(bytes.Repeat([]byte{0}, 32-len(b)), b...)
}

func sha256Of(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
