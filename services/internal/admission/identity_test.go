package admission

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

type identityFixture struct {
	now          time.Time
	private      *ecdsa.PrivateKey
	peer         *x509.Certificate
	registration registrationSnapshot
	key          signingKeySnapshot
	header       map[string]any
	claims       map[string]any
}

func newIdentityFixture(t *testing.T) identityFixture {
	t.Helper()
	now := time.Unix(1800000000, 0).UTC()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(59 * time.Minute)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return identityFixture{
		now: now, private: private, peer: peer,
		registration: registrationSnapshot{id: "registration-1", active: true, certificateSHA256: map[[32]byte]struct{}{sha256.Sum256(raw): {}}},
		key:          signingKeySnapshot{kid: "key-1", publicKey: &private.PublicKey, active: true, acceptFrom: now.Add(-time.Hour), acceptUntil: now.Add(time.Hour)},
		header:       map[string]any{"alg": "ES256", "kid": "key-1"},
		claims:       map[string]any{"iss": "urn:rl-openshell:admission:v1", "aud": "urn:rl-openshell:admission-api:v1", "sub": "registration-1", "jti": "token-1", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()},
	}
}

func (f identityFixture) token(t *testing.T) string {
	t.Helper()
	header, err := json.Marshal(f.header)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(f.claims)
	if err != nil {
		t.Fatal(err)
	}
	return f.sign(t, string(header), string(claims))
}

func (f identityFixture) sign(t *testing.T, header, claims string) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, f.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestIdentityValidAndRotation(t *testing.T) {
	f := newIdentityFixture(t)
	for _, name := range []string{"original", "rotated"} {
		t.Run(name, func(t *testing.T) {
			if name == "rotated" {
				rotated := newIdentityFixture(t)
				f.peer, f.private = rotated.peer, rotated.private
				f.registration.certificateSHA256[sha256.Sum256(f.peer.Raw)] = struct{}{}
				f.key.publicKey, f.key.kid = &f.private.PublicKey, "key-2"
				f.header["kid"] = "key-2"
			}
			id, err := verifyAccessToken(f.token(t), f.peer, f.registration, f.key, f.now)
			if err != nil || id != "registration-1" {
				t.Fatalf("id=%q err=%v", id, err)
			}
		})
	}
}

func TestIdentityRejects(t *testing.T) {
	cases := []struct {
		name   string
		change func(*identityFixture)
	}{
		{"issuer", func(f *identityFixture) { f.claims["iss"] = "wrong" }},
		{"audience", func(f *identityFixture) { f.claims["aud"] = []string{"urn:rl-openshell:admission-api:v1"} }},
		{"subject", func(f *identityFixture) { f.claims["sub"] = "other" }},
		{"empty_jti", func(f *identityFixture) { f.claims["jti"] = "" }},
		{"missing_iat", func(f *identityFixture) { delete(f.claims, "iat") }},
		{"null_iat", func(f *identityFixture) { f.claims["iat"] = nil }},
		{"fractional_exp", func(f *identityFixture) { f.claims["exp"] = 1800000000.5 }},
		{"future_iat", func(f *identityFixture) { f.claims["iat"] = f.now.Unix() + 1; f.claims["nbf"] = f.now.Unix() + 1 }},
		{"before_nbf", func(f *identityFixture) { f.claims["nbf"] = f.now.Unix() + 1 }},
		{"at_exp", func(f *identityFixture) { f.now = f.now.Add(10 * time.Minute) }},
		{"ttl_601", func(f *identityFixture) { f.claims["exp"] = f.now.Unix() + 601 }},
		{"ttl_overflow", func(f *identityFixture) {
			f.claims["iat"] = int64(-9223372036854775808)
			f.claims["exp"] = int64(9223372036854775807)
		}},
		{"iat_after_nbf", func(f *identityFixture) { f.claims["iat"] = f.now.Unix(); f.claims["nbf"] = f.now.Unix() - 1 }},
		{"nbf_equals_exp", func(f *identityFixture) { f.claims["nbf"] = f.claims["exp"] }},
		{"algorithm", func(f *identityFixture) { f.header["alg"] = "HS256" }},
		{"kid", func(f *identityFixture) { f.header["kid"] = "other" }},
		{"crit", func(f *identityFixture) { f.header["crit"] = []string{} }},
		{"jku", func(f *identityFixture) { f.header["jku"] = "https://invalid" }},
		{"jwk", func(f *identityFixture) { f.header["jwk"] = nil }},
		{"x5u", func(f *identityFixture) { f.header["x5u"] = "https://invalid" }},
		{"x5c", func(f *identityFixture) { f.header["x5c"] = []string{} }},
		{"inactive_registration", func(f *identityFixture) { f.registration.active = false }},
		{"revoked_registration", func(f *identityFixture) { f.registration.revoked = true }},
		{"empty_registration", func(f *identityFixture) { f.registration.id = ""; f.claims["sub"] = "" }},
		{"inactive_key", func(f *identityFixture) { f.key.active = false }},
		{"revoked_key", func(f *identityFixture) { f.key.revoked = true }},
		{"nil_key", func(f *identityFixture) { f.key.publicKey = nil }},
		{"nil_coordinate", func(f *identityFixture) { f.key.publicKey = &ecdsa.PublicKey{Curve: elliptic.P256()} }},
		{"wrong_curve", func(f *identityFixture) {
			f.key.publicKey = &ecdsa.PublicKey{Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(1)}
		}},
		{"off_curve", func(f *identityFixture) {
			f.key.publicKey = &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
		}},
		{"wrong_key", func(f *identityFixture) { f.key.publicKey = &newIdentityFixture(t).private.PublicKey }},
		{"empty_kid", func(f *identityFixture) { f.key.kid = ""; f.header["kid"] = "" }},
		{"key_before_start", func(f *identityFixture) { f.key.acceptFrom = f.now.Add(time.Nanosecond) }},
		{"key_at_end", func(f *identityFixture) { f.key.acceptUntil = f.now }},
		{"key_empty_interval", func(f *identityFixture) { f.key.acceptFrom = f.key.acceptUntil }},
		{"retirement_deadline", func(f *identityFixture) { v := f.now.Add(-10 * time.Minute); f.key.retiredAt = &v }},
		{"retirement_ancient", func(f *identityFixture) { v := time.Unix(-9223372036854775807, 0); f.key.retiredAt = &v }},
		{"nil_peer", func(f *identityFixture) { f.peer = nil }},
		{"empty_peer", func(f *identityFixture) { f.peer = &x509.Certificate{} }},
		{"unbound_peer", func(f *identityFixture) { f.registration.certificateSHA256 = nil }},
		{"malformed_peer", func(f *identityFixture) {
			f.peer = &x509.Certificate{Raw: []byte("bad")}
			f.registration.certificateSHA256 = map[[32]byte]struct{}{sha256.Sum256(f.peer.Raw): {}}
		}},
		{"expired_peer", func(f *identityFixture) {
			f.now = f.peer.NotAfter
			f.claims["iat"] = f.now.Unix()
			f.claims["nbf"] = f.now.Unix()
			f.claims["exp"] = f.now.Unix() + 60
		}},
		{"peer_before_start", func(f *identityFixture) {
			f.now = f.peer.NotBefore.Add(-time.Nanosecond)
			f.claims["iat"] = f.now.Unix()
			f.claims["nbf"] = f.now.Unix()
			f.claims["exp"] = f.now.Unix() + 60
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newIdentityFixture(t)
			tc.change(&f)
			id, err := verifyAccessToken(f.token(t), f.peer, f.registration, f.key, f.now)
			if err == nil || id != "" {
				t.Fatalf("accepted id=%q err=%v", id, err)
			}
		})
	}
}

func TestIdentityEncoding(t *testing.T) {
	f := newIdentityFixture(t)
	claims, _ := json.Marshal(f.claims)
	header, _ := json.Marshal(f.header)
	valid := f.token(t)
	parts := strings.Split(valid, ".")
	cases := map[string]string{
		"empty": "", "oversized": strings.Repeat("a", 16385), "segments": valid + ".x", "base64": "!." + parts[1] + "." + parts[2],
		"padding": parts[0] + "=." + parts[1] + "." + parts[2], "bad_signature": parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
		"short_signature": parts[0] + "." + parts[1] + ".AA", "json": f.sign(t, "{", string(claims)),
		"header_duplicate": f.sign(t, `{"alg":"ES256","alg":"ES256","kid":"key-1"}`, string(claims)),
		"claim_duplicate":  f.sign(t, string(header), strings.TrimSuffix(string(claims), "}")+`,"jti":"duplicate"}`),
		"trailing_json":    f.sign(t, string(header), string(claims)+" {}"),
		"null_claims":      f.sign(t, string(header), "null"),
		"invalid_utf8":     f.sign(t, string(header), strings.TrimSuffix(string(claims), "}")+",\"extra\":\""+string([]byte{0xff})+"\"}"),
		"nested_duplicate": f.sign(t, string(header), strings.TrimSuffix(string(claims), "}")+`,"extra":{"a":1,"a":2}}`),
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			id, err := verifyAccessToken(token, f.peer, f.registration, f.key, f.now)
			if err == nil || id != "" {
				t.Fatalf("accepted id=%q err=%v", id, err)
			}
		})
	}
}

func TestIdentityCertificateLifetime(t *testing.T) {
	for _, duration := range []time.Duration{time.Hour + time.Second, 0, -time.Second} {
		t.Run(duration.String(), func(t *testing.T) {
			f := newIdentityFixture(t)
			template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: f.now, NotAfter: f.now.Add(duration)}
			raw, err := x509.CreateCertificate(rand.Reader, template, template, &f.private.PublicKey, f.private)
			if err != nil {
				t.Fatal(err)
			}
			// Contradictory caller metadata must not hide an invalid Raw lifetime.
			f.peer.Raw = raw
			f.registration.certificateSHA256 = map[[32]byte]struct{}{sha256.Sum256(raw): {}}
			if id, err := verifyAccessToken(f.token(t), f.peer, f.registration, f.key, f.now); err == nil || id != "" {
				t.Fatalf("accepted id=%q err=%v", id, err)
			}
		})
	}
}

func TestIdentityRequiredClaims(t *testing.T) {
	for _, name := range []string{"iss", "aud", "sub", "jti", "iat", "nbf", "exp"} {
		for _, null := range []bool{false, true} {
			mode := "missing"
			if null {
				mode = "null"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				f := newIdentityFixture(t)
				if null {
					f.claims[name] = nil
				} else {
					delete(f.claims, name)
				}
				if id, err := verifyAccessToken(f.token(t), f.peer, f.registration, f.key, f.now); err == nil || id != "" {
					t.Fatalf("accepted id=%q err=%v", id, err)
				}
			})
		}
	}
}

func TestIdentityBoundaries(t *testing.T) {
	for _, name := range []string{"key_start", "retirement_before_deadline", "certificate_metadata_ignored", "ttl_1", "certificate_start"} {
		t.Run(name, func(t *testing.T) {
			f := newIdentityFixture(t)
			switch name {
			case "key_start":
				f.key.acceptFrom = f.now
			case "retirement_before_deadline":
				v := f.now.Add(-10*time.Minute + time.Nanosecond)
				f.key.retiredAt = &v
			case "certificate_metadata_ignored":
				copy := *f.peer
				copy.NotBefore = f.now.Add(time.Hour)
				copy.NotAfter = f.now.Add(-time.Hour)
				f.peer = &copy
			case "ttl_1":
				f.claims["exp"] = f.now.Unix() + 1
			case "certificate_start":
				f.now = f.peer.NotBefore
				f.claims["iat"] = f.now.Unix()
				f.claims["nbf"] = f.now.Unix()
				f.claims["exp"] = f.now.Unix() + 60
			}
			id, err := verifyAccessToken(f.token(t), f.peer, f.registration, f.key, f.now)
			if err != nil || id != f.registration.id {
				t.Fatalf("id=%q err=%v", id, err)
			}
		})
	}
}
