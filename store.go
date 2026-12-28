package main

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// link is one shortened target. every link always carries a generated
// 8-char base62 code (the la.playa short-id pattern); slug is an
// optional human alias on the same row. both names live in one shared
// namespace and share disable/expiry/click state.
type link struct {
	ID         int64  `json:"-"`
	Code       string `json:"code"`
	Slug       string `json:"slug,omitempty"`
	URL        string `json:"url"`
	CreatedAt  int64  `json:"created_at"`
	CreatedBy  string `json:"created_by"`
	Disabled   bool   `json:"disabled"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	Hits       int64  `json:"hits"`
	LastHitAt  int64  `json:"last_hit_at,omitempty"`
	DeletedAt  int64  `json:"deleted_at,omitempty"`
}

var (
	errNotFound  = errors.New("not found")
	errNameTaken = errors.New("name taken")
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

const schema = `
CREATE TABLE IF NOT EXISTS links (
  id          INTEGER PRIMARY KEY,
  code        TEXT NOT NULL UNIQUE,
  slug        TEXT UNIQUE,
  url         TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  created_by  TEXT NOT NULL,
  disabled    INTEGER NOT NULL DEFAULT 0,
  expires_at  INTEGER,
  hits        INTEGER NOT NULL DEFAULT 0,
  last_hit_at INTEGER,
  deleted_at  INTEGER
);
CREATE INDEX IF NOT EXISTS links_slug_idx ON links(slug);
CREATE INDEX IF NOT EXISTS links_created_idx ON links(created_at DESC);
`

type store struct{ db *sql.DB }

func openStore(path string) (*store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // wal + single writer; redirect reads stay cheap
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	// tombstone column for dbs created before it existed
	_, _ = db.Exec(`ALTER TABLE links ADD COLUMN deleted_at INTEGER`)
	return &store{db: db}, nil
}

func (s *store) close() error { return s.db.Close() }

// nameTaken reports whether name (exact) or, for slugs, its lowercase
// form collides with any existing code or slug. codes are
// case-sensitive base62; slugs are lowercase. a slug may not equal a
// lowercased code, and a generated code may not lowercase to a slug,
// so the two forms can never be confused for each other.
func nameTakenTx(tx *sql.Tx, name string, isSlug bool) (bool, error) {
	var n int
	err := tx.QueryRow(
		`SELECT COUNT(*) FROM links WHERE code = ? OR slug = ? OR lower(code) = ?`,
		name, name, strings.ToLower(name)).Scan(&n)
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	if !isSlug {
		// generated code: also refuse if it lowercases onto a slug
		err = tx.QueryRow(`SELECT COUNT(*) FROM links WHERE slug = ?`,
			strings.ToLower(name)).Scan(&n)
		if err != nil {
			return false, err
		}
		return n > 0, nil
	}
	return false, nil
}

func genCode() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	out := make([]byte, 8)
	for i, v := range b {
		// rejection-free enough: 256 = 4*62 + 8, bias is negligible
		// for an opaque id and collision retry covers correctness.
		out[i] = base62[int(v)%62]
	}
	return string(out), nil
}

// create inserts a link, generating a unique code with collision
// retry against the shared namespace. slug may be "".
func (s *store) create(rawURL, slug, createdBy string, expiresAt int64) (*link, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if slug != "" {
		taken, err := nameTakenTx(tx, slug, true)
		if err != nil {
			return nil, err
		}
		if taken {
			return nil, errNameTaken
		}
	}
	now := time.Now().Unix()
	for attempt := 0; attempt < 64; attempt++ {
		code, err := genCode()
		if err != nil {
			return nil, err
		}
		taken, err := nameTakenTx(tx, code, false)
		if err != nil {
			return nil, err
		}
		if taken {
			continue
		}
		var slugArg any
		if slug != "" {
			slugArg = slug
		}
		var expArg any
		if expiresAt > 0 {
			expArg = expiresAt
		}
		res, err := tx.Exec(
			`INSERT INTO links(code, slug, url, created_at, created_by, expires_at)
			 VALUES(?,?,?,?,?,?)`, code, slugArg, rawURL, now, createdBy, expArg)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				continue
			}
			return nil, err
		}
		id, _ := res.LastInsertId()
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &link{ID: id, Code: code, Slug: slug, URL: rawURL,
			CreatedAt: now, CreatedBy: createdBy, ExpiresAt: expiresAt}, nil
	}
	return nil, fmt.Errorf("could not mint a unique code")
}

const linkCols = `id, code, COALESCE(slug,''), url, created_at, created_by,
	disabled, COALESCE(expires_at,0), hits, COALESCE(last_hit_at,0),
	COALESCE(deleted_at,0)`

func scanLink(row interface{ Scan(...any) error }) (*link, error) {
	var l link
	var disabled int
	err := row.Scan(&l.ID, &l.Code, &l.Slug, &l.URL, &l.CreatedAt,
		&l.CreatedBy, &disabled, &l.ExpiresAt, &l.Hits, &l.LastHitAt,
		&l.DeletedAt)
	if err == sql.ErrNoRows {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	l.Disabled = disabled != 0
	return &l, nil
}

// byName resolves either form: exact code first, then exact slug.
func (s *store) byName(name string) (*link, error) {
	l, err := scanLink(s.db.QueryRow(
		`SELECT `+linkCols+` FROM links WHERE code = ?`, name))
	if err == nil {
		return l, nil
	}
	if err != errNotFound {
		return nil, err
	}
	return scanLink(s.db.QueryRow(
		`SELECT `+linkCols+` FROM links WHERE slug = ?`, name))
}

func (s *store) list(q string, limit int) ([]*link, error) {
	return s.listScoped(q, limit, false, true)
}

// listRedacted is the agent-token read: tombstones included (state
// is metadata), search matches code/slug only — never the target,
// so q cannot be used as an oracle against stored urls.
func (s *store) listRedacted(q string, limit int) ([]*link, error) {
	return s.listScoped(q, limit, true, false)
}

func (s *store) listScoped(q string, limit int, includeDeleted, searchURL bool) ([]*link, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	where := "deleted_at IS NULL"
	if includeDeleted {
		where = "1=1"
	}
	var rows *sql.Rows
	var err error
	if q == "" {
		rows, err = s.db.Query(`SELECT `+linkCols+
			` FROM links WHERE `+where+` ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	} else if searchURL {
		like := "%" + q + "%"
		rows, err = s.db.Query(`SELECT `+linkCols+` FROM links
			WHERE `+where+` AND (code LIKE ? OR slug LIKE ? OR url LIKE ?)
			ORDER BY created_at DESC, id DESC LIMIT ?`, like, like, like, limit)
	} else {
		like := "%" + q + "%"
		rows, err = s.db.Query(`SELECT `+linkCols+` FROM links
			WHERE `+where+` AND (code LIKE ? OR slug LIKE ?)
			ORDER BY created_at DESC, id DESC LIMIT ?`, like, like, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*link{}
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// update edits destination/slug/disabled/expiry by code. slugSet
// distinguishes "leave slug" from "clear slug" (slug == "").
func (s *store) update(code, rawURL string, slugSet bool, slug string,
	disabled *bool, expiresSet bool, expiresAt int64) (*link, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	cur, err := scanLink(tx.QueryRow(
		`SELECT `+linkCols+` FROM links WHERE code = ? AND deleted_at IS NULL`, code))
	if err != nil {
		return nil, err
	}
	if rawURL != "" {
		cur.URL = rawURL
	}
	if slugSet {
		if slug != "" && slug != cur.Slug {
			// collision check excludes this row's own names
			var n int
			err := tx.QueryRow(`SELECT COUNT(*) FROM links
				WHERE id != ? AND (code = ? OR slug = ? OR lower(code) = ?)`,
				cur.ID, slug, slug, slug).Scan(&n)
			if err != nil {
				return nil, err
			}
			if n > 0 {
				return nil, errNameTaken
			}
		}
		cur.Slug = slug
	}
	if disabled != nil {
		cur.Disabled = *disabled
	}
	if expiresSet {
		cur.ExpiresAt = expiresAt
	}
	var slugArg, expArg any
	if cur.Slug != "" {
		slugArg = cur.Slug
	}
	if cur.ExpiresAt > 0 {
		expArg = cur.ExpiresAt
	}
	dis := 0
	if cur.Disabled {
		dis = 1
	}
	_, err = tx.Exec(`UPDATE links SET url=?, slug=?, disabled=?, expires_at=?
		WHERE id=?`, cur.URL, slugArg, dis, expArg, cur.ID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, errNameTaken
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return cur, nil
}

// delete tombstones the row: the code/slug stay issued forever and
// can never be re-pointed at a different destination. the target
// is purged — a tombstone remembers the name, not where it pointed.
func (s *store) delete(code string) error {
	res, err := s.db.Exec(`UPDATE links SET deleted_at = ?, disabled = 1, url = ''
		WHERE code = ? AND deleted_at IS NULL`, time.Now().Unix(), code)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	return nil
}

// recordHit counts a successful resolve. no ip, no ua, nothing else
// is retained: count + last-clicked only.
func (s *store) recordHit(id int64) {
	_, _ = s.db.Exec(`UPDATE links SET hits = hits + 1, last_hit_at = ?
		WHERE id = ?`, time.Now().Unix(), id)
}
