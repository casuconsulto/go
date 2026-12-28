package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func testStore(t *testing.T) *store {
	t.Helper()
	st, err := openStore(filepath.Join(t.TempDir(), "go.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.close() })
	return st
}

func TestCreateMintsCodeAndSlugResolvesSame(t *testing.T) {
	st := testStore(t)
	l, err := st.create("https://example.com/a?x=1#frag", "demo-link", "oz", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Code) != 8 {
		t.Fatalf("code %q not 8 chars", l.Code)
	}
	for _, c := range l.Code {
		if !strings.ContainsRune(base62, c) {
			t.Fatalf("code %q has non-base62 char %q", l.Code, c)
		}
	}
	byCode, err := st.byName(l.Code)
	if err != nil || byCode.ID != l.ID {
		t.Fatalf("by code: %v %+v", err, byCode)
	}
	bySlug, err := st.byName("demo-link")
	if err != nil || bySlug.ID != l.ID {
		t.Fatalf("by slug: %v %+v", err, bySlug)
	}
	if bySlug.URL != "https://example.com/a?x=1#frag" {
		t.Fatalf("url mutated: %q", bySlug.URL)
	}
}

func TestSharedNamespaceCollisions(t *testing.T) {
	st := testStore(t)
	l, err := st.create("https://example.com/", "taken-slug", "oz", 0)
	if err != nil {
		t.Fatal(err)
	}
	// slug vs existing slug
	if _, err := st.create("https://example.com/2", "taken-slug", "oz", 0); err != errNameTaken {
		t.Fatalf("slug/slug collision: %v", err)
	}
	// slug vs existing code (exact, when code happens lowercase-safe)
	if _, err := st.create("https://example.com/3", strings.ToLower(l.Code), "oz", 0); err == nil {
		// lower(code) may be invalid slug shape (starts digit is fine,
		// length 8 fine) — namespace must refuse it either way.
		t.Fatal("slug equal to lowercased code was accepted")
	}
	// generated codes never collide with slugs or each other
	seen := map[string]bool{l.Code: true, "taken-slug": true}
	for i := 0; i < 200; i++ {
		nl, err := st.create("https://example.com/x", "", "agent", 0)
		if err != nil {
			t.Fatal(err)
		}
		if seen[nl.Code] || seen[strings.ToLower(nl.Code)] {
			t.Fatalf("generated code collision: %q", nl.Code)
		}
		seen[nl.Code] = true
	}
}

func TestUpdateSlugCollisionAndClear(t *testing.T) {
	st := testStore(t)
	a, _ := st.create("https://example.com/a", "alpha", "oz", 0)
	b, _ := st.create("https://example.com/b", "", "oz", 0)
	if _, err := st.update(b.Code, "", true, "alpha", nil, false, 0); err != errNameTaken {
		t.Fatalf("update slug collision: %v", err)
	}
	if _, err := st.update(b.Code, "", true, strings.ToLower(a.Code), nil, false, 0); err == nil {
		t.Fatal("update slug onto lowercased code accepted")
	}
	upd, err := st.update(a.Code, "", true, "", nil, false, 0)
	if err != nil || upd.Slug != "" {
		t.Fatalf("clear slug: %v %+v", err, upd)
	}
	if _, err := st.byName("alpha"); err != errNotFound {
		t.Fatalf("cleared slug still resolves: %v", err)
	}
}

func TestDisableExpiryHitsDelete(t *testing.T) {
	st := testStore(t)
	l, _ := st.create("https://example.com/", "state-test", "oz", 0)
	st.recordHit(l.ID)
	st.recordHit(l.ID)
	got, _ := st.byName(l.Code)
	if got.Hits != 2 || got.LastHitAt == 0 {
		t.Fatalf("hits not counted: %+v", got)
	}
	off := true
	if _, err := st.update(l.Code, "", false, "", &off, false, 0); err != nil {
		t.Fatal(err)
	}
	got, _ = st.byName("state-test")
	if !got.Disabled {
		t.Fatal("disable not shared across slug form")
	}
	if err := st.delete(l.Code); err != nil {
		t.Fatal(err)
	}
	got, err := st.byName(l.Code)
	if err != nil || !got.Disabled {
		t.Fatalf("tombstone must remain, disabled: %v %+v", err, got)
	}
	if got.URL != "" {
		t.Fatalf("tombstone must purge target, kept %q", got.URL)
	}
	if _, err := st.create("https://example.com/new", "state-test", "oz", 0); err != errNameTaken {
		t.Fatalf("tombstoned slug reissued: %v", err)
	}
	if err := st.delete(l.Code); err != errNotFound {
		t.Fatalf("double delete: %v", err)
	}
}

func TestListSearch(t *testing.T) {
	st := testStore(t)
	_, _ = st.create("https://example.com/one", "first", "oz", 0)
	_, _ = st.create("https://example.org/two", "", "agent", 0)
	all, err := st.list("", 200)
	if err != nil || len(all) != 2 {
		t.Fatalf("list all: %v %d", err, len(all))
	}
	found, _ := st.list("first", 200)
	if len(found) != 1 || found[0].Slug != "first" {
		t.Fatalf("search slug: %+v", found)
	}
	found, _ = st.list("example.org", 200)
	if len(found) != 1 {
		t.Fatalf("search url: %+v", found)
	}
}
