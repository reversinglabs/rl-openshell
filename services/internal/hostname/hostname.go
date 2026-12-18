// Package hostname provides the shared host form used by policy checks.
package hostname

import (
	"net"
	"strings"
	"unicode"
)

// Canonical removes a port and one trailing dot, and lowercases the host.
// It rejects ambiguous labels and input outside the supported ASCII host form.
func Canonical(raw string) (host string, ok bool) {
	for _, r := range raw {
		if r > unicode.MaxASCII || unicode.IsSpace(r) || r == '@' || r == '/' {
			return "", false
		}
	}
	host = raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := host[1 : len(host)-1]
		base, _, _ := strings.Cut(inner, "%")
		if net.ParseIP(base) != nil && strings.Contains(base, ":") {
			host = inner
		}
	}
	if base, _, scoped := strings.Cut(host, "%"); scoped && net.ParseIP(base) != nil && strings.Contains(base, ":") {
		return "", false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", false
		}
	}
	return host, true
}

// NeedsReview identifies hosts that must not use automatic domain approval.
// Its input is normally the result of Canonical.
func NeedsReview(host string) bool {
	if net.ParseIP(host) != nil || strings.Contains(host, "*") {
		return true
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" {
			return true
		}
	}
	last := strings.ToLower(labels[len(labels)-1])
	hex := strings.HasPrefix(last, "0x")
	if hex {
		last = last[2:]
	}
	if last == "" {
		return false
	}
	for _, r := range last {
		if r >= '0' && r <= '9' {
			continue
		}
		if hex && r >= 'a' && r <= 'f' {
			continue
		}
		return false
	}
	return true
}

// MatchesListed reports whether host covers a listed domain or its subdomains.
// Wildcards conservatively cover a listed domain when their final literal
// suffix is empty or matches on a label boundary.
func MatchesListed(host, listed string) bool {
	host, hostOK := Canonical(host)
	listed, listedOK := Canonical(listed)
	if !hostOK || !listedOK {
		return false
	}
	if host == listed || strings.HasSuffix(host, "."+listed) {
		return true
	}
	if star := strings.LastIndex(host, "*"); star >= 0 {
		suffix := strings.TrimPrefix(host[star+1:], ".")
		return suffix == "" || listed == suffix || strings.HasSuffix(listed, "."+suffix)
	}
	return false
}
