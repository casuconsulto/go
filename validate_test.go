package main

import "testing"

func TestValidateTarget(t *testing.T) {
	good := []string{
		"https://example.com/",
		"http://example.com/path?a=1&b=%20#frag/ment?x",
		"https://sub.example.co.uk:8443/p?q=hello+world#token=abc%3D%3D",
	}
	for _, u := range good {
		if err := validateTarget(u); err != nil {
			t.Errorf("good url refused %q: %v", u, err)
		}
	}
	bad := []string{
		"", "example.com", "javascript:alert(1)", "data:text/html,hi",
		"file:///etc/passwd", "ftp://example.com/",
		"https://user:pass@example.com/",
		"https://go.casuconsulto.click/abc",
		"https://go.preview.casuconsulto.click/abc",
		"http://localhost:8153/", "http://127.0.0.1/", "http://10.0.0.5/",
		"http://192.168.1.1/", "http://[::1]/",
		"https://exa mple.com/", "https://example.com/\n",
	}
	for _, u := range bad {
		if err := validateTarget(u); err == nil {
			t.Errorf("bad url accepted %q", u)
		}
	}
	long := "https://example.com/"
	for len(long) <= 4096 {
		long += "a"
	}
	if err := validateTarget(long); err == nil {
		t.Error("absurd length accepted")
	}
}

func TestValidateSlug(t *testing.T) {
	// a plain 4-letter lowercase word must be accepted; it is held
	// for oz's first real link and must not be reserved or used here.
	if err := validateSlug("muse"); err != nil {
		t.Fatalf("plain word slug refused: %v", err)
	}
	for _, s := range []string{"", "ab", "a-b", "demo-link", "x9", "2026"} {
		if err := validateSlug(s); err != nil {
			t.Errorf("good slug %q refused: %v", s, err)
		}
	}
	for _, s := range []string{"a", "Abc", "has space", "-lead", "trail-",
		"under_score", "dot.name", "api", "login", "healthz", "robots"} {
		if err := validateSlug(s); err == nil {
			t.Errorf("bad slug %q accepted", s)
		}
	}
}
