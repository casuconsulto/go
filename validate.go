package main

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// reserved names can never be slugs (and generated codes that would
// lowercase onto one are refused by the namespace check): routes,
// assets, and words the service itself owns.
var reserved = map[string]bool{
	"api": true, "login": true, "logout": true, "healthz": true,
	"health": true, "assets": true, "static": true, "public": true,
	"themes": true, "fonts": true, "robots": true, "favicon": true,
	"og": true, "admin": true, "manage": true, "links": true,
	"new": true, "edit": true, "delete": true, "disable": true,
	"enable": true, "auth": true, "passkey": true, "session": true,
	"go": true, "help": true, "about": true, "index": true,
	"app": true, "styles": true, "boot": true, "manifest": true,
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,63}$`)

func validateSlug(slug string) error {
	if slug == "" {
		return nil
	}
	if !slugRe.MatchString(slug) {
		return errors.New("slug must be 2-64 chars: lowercase letters, digits, hyphens, starting alphanumeric")
	}
	if reserved[slug] {
		return errors.New("slug is reserved")
	}
	if strings.HasSuffix(slug, "-") {
		return errors.New("slug must not end with a hyphen")
	}
	return nil
}

// ownHosts are this service's names; shortening one of its own urls
// would loop, so they are refused as targets.
var ownHosts = map[string]bool{
	"go.casuconsulto.click":         true,
	"go.preview.casuconsulto.click": true,
	"go.dev.casuconsulto.click":     true,
}

// validateTarget checks a destination without normalizing it. the
// stored string is the caller's exact bytes (outer whitespace
// trimmed by the caller): query and fragment are payload and must
// round-trip byte-exact into the 302 Location.
func validateTarget(raw string) error {
	if raw == "" {
		return errors.New("url is required")
	}
	if len(raw) > 8192 {
		return errors.New("url is too long (8192 max)")
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f {
			return errors.New("url contains whitespace or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("url does not parse")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("only http and https urls")
	}
	if u.Host == "" {
		return errors.New("url has no host")
	}
	if u.User != nil {
		return errors.New("urls with embedded credentials are refused")
	}
	host := strings.ToLower(u.Hostname())
	if ownHosts[host] {
		return errors.New("that is this service itself; refusing to loop")
	}
	if host == "localhost" || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") {
		return errors.New("local hosts are refused")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return errors.New("private or loopback addresses are refused")
		}
	}
	return nil
}
