package extauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func signedToken(t *testing.T, key ed25519.PrivateKey, claims Claims) string {
	t.Helper()
	h, _ := json.Marshal(header{Alg: "EdDSA", Kid: "key", Typ: ExtensionJWTType})
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	msg := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	return msg + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(msg)))
}

type testStream struct {
	grpc.ServerStream
	ctx context.Context
}

func TestJWKSRedirectRejected(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jwk{{Kty: "OKP", Crv: "Ed25519", Kid: "key", X: base64.RawURLEncoding.EncodeToString(pub)}}})
	}))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer origin.Close()
	v := NewVerifier(origin.URL, "aud", "openshell-gateway:test")
	v.HTTP.Transport = origin.Client().Transport
	if _, err := v.key(context.Background(), "key"); err == nil {
		t.Fatal("redirect supplied trusted key")
	}
	if redirected {
		t.Fatal("JWKS redirect was followed")
	}
}

func (s *testStream) Context() context.Context { return s.ctx }

func TestTokenInterceptorsAndKeyFreshness(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	failFetch := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failFetch {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jwk{{Kty: "OKP", Crv: "Ed25519", Kid: "key", X: base64.RawURLEncoding.EncodeToString(pub)}}})
	}))
	defer s.Close()
	v := NewVerifier(s.URL, "aud", "openshell-gateway:test")
	v.Clock = func() time.Time { return now }
	claims := Claims{Issuer: v.Issuer, Audience: audience{v.Audience}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), CallerKind: "gateway"}
	check := func(t *testing.T, token string, wantOK bool) {
		t.Helper()
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
		called := false
		_, err := v.UnaryInterceptor()(ctx, nil, nil, func(ctx context.Context, _ any) (any, error) {
			called = true
			if _, ok := FromContext(ctx); !ok {
				t.Error("missing verified claims")
			}
			return nil, nil
		})
		if called != wantOK || (err == nil) != wantOK || (!wantOK && status.Code(err) != codes.Unauthenticated) {
			t.Fatalf("unary called=%v error=%v wantOK=%v", called, err, wantOK)
		}
		called = false
		err = v.StreamInterceptor()(nil, &testStream{ctx: ctx}, nil, func(_ any, ss grpc.ServerStream) error {
			called = true
			if _, ok := FromContext(ss.Context()); !ok {
				t.Error("missing stream claims")
			}
			return nil
		})
		if called != wantOK || (err == nil) != wantOK || (!wantOK && status.Code(err) != codes.Unauthenticated) {
			t.Fatalf("stream called=%v error=%v wantOK=%v", called, err, wantOK)
		}
	}
	token := signedToken(t, key, claims)
	check(t, token, true)
	for _, field := range []string{"issuer", "audience", "expired", "caller", "sandbox", "signature"} {
		t.Run(field, func(t *testing.T) {
			c := claims
			signingKey := key
			switch field {
			case "issuer":
				c.Issuer = "openshell-gateway:other"
			case "audience":
				c.Audience = audience{"other"}
			case "expired":
				c.ExpiresAt = now.Add(-time.Minute).Unix()
			case "caller":
				c.CallerKind = "other"
			case "sandbox":
				c.CallerKind = "supervisor"
			case "signature":
				_, signingKey, _ = ed25519.GenerateKey(nil)
			}
			check(t, signedToken(t, signingKey, c), false)
		})
	}
	failFetch = true
	now = now.Add(10*time.Minute - time.Second)
	check(t, token, true) // Still inside the bounded cache lifetime.
	now = now.Add(time.Second)
	check(t, token, false) // An outage cannot extend key trust indefinitely.
}
