package hostname

import "testing"

func TestCanonicalIPv6Review(t *testing.T) {
	for _, raw := range []string{"[::1]", "[2001:db8::1]", "[2001:db8::1]:443"} {
		t.Run(raw, func(t *testing.T) {
			host, ok := Canonical(raw)
			if !ok || !NeedsReview(host) {
				t.Fatalf("Canonical(%q) = %q, %t; IP must require review", raw, host, ok)
			}
		})
	}
	for _, raw := range []string{"fe80::1%en0", "[fe80::1%en0]", "[fe80::1%en0]:443"} {
		t.Run(raw, func(t *testing.T) {
			if host, ok := Canonical(raw); ok {
				t.Fatalf("Canonical(%q) = %q; scoped IPv6 must be rejected", raw, host)
			}
		})
	}
}

func TestCanonical(t *testing.T) {
	tests := []struct {
		raw, want string
		ok        bool
	}{
		{"EVIL.Example.", "evil.example", true},
		{"pypi.org:443", "pypi.org", true},
		{"[2001:db8::1]:443", "2001:db8::1", true},
		{"2001:db8::1", "2001:db8::1", true},
		{"u@pypi.org", "", false},
		{"pypi.org/simple", "", false},
		{"bücher.example", "", false},
		{"", "", false},
		{"pypi.org ", "", false},
		{"pypi.\torg", "", false},
		{"pypi.org..", "", false},
		{"a..b", "", false},
		{".pypi.org", "", false},
		{".", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, ok := Canonical(tt.raw)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("Canonical(%q) = (%q, %t), want (%q, %t)", tt.raw, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestNeedsReview(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"151.101.0.223", true},
		{"2001:db8::1", true},
		{"*.evil.example", true},
		{"pypi.org", false},
		{"2130706433", true},
		{"10.1", true},
		{"0x7f000001", true},
		{"host.0X7F", true},
		{"host.123", true},
		{"host.0xzz", false},
		{"host.123abc", false},
		{"pypi.org..", true},
		{"a..b", true},
		{".pypi.org", true},
		{"", true},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			if got := NeedsReview(tt.host); got != tt.want {
				t.Fatalf("NeedsReview(%q) = %t, want %t", tt.host, got, tt.want)
			}
		})
	}
}

func TestMatchesListed(t *testing.T) {
	tests := []struct {
		host, listed string
		want         bool
	}{
		{"pypi.org", "pypi.org", true},
		{"cdn.pypi.org.", "pypi.org", true},
		{"PYPI.ORG:443", "PyPI.org.", true},
		{"notpypi.org", "pypi.org", false},
		{"*rg", "pypi.org", false},
		{"*.pypi.org", "pypi.org", true},
		{"*", "pypi.org", true},
		{"**", "pypi.org", true},
		{"*.org", "pypi.org", true},
		{"**.pypi.org", "pypi.org", true},
		{"pypi.*", "pypi.org", true},
		{"*.evil.example", "pypi.org", false},
		{"pypi.org.evil.example", "pypi.org", false},
		{"pypi.org..", "pypi.org", false},
		{"a..pypi.org", "pypi.org", false},
		{".pypi.org", "pypi.org", false},
		{"pypi.org", "pypi.org..", false},
		{"", "pypi.org", false},
		{"pypi.org", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.host+"/"+tt.listed, func(t *testing.T) {
			if got := MatchesListed(tt.host, tt.listed); got != tt.want {
				t.Fatalf("MatchesListed(%q, %q) = %t, want %t", tt.host, tt.listed, got, tt.want)
			}
		})
	}
}
