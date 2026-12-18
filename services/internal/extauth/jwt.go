// Package extauth verifies the extension JWTs the OpenShell gateway and
// supervisors attach to every call (gRPC metadata "authorization: Bearer
// <jwt>"). Shape, from crates/openshell-extension-core/src/jwt.rs and
// crates/openshell-server/src/auth/sandbox_jwt.rs:
//
//	header: alg=EdDSA, kid=<kid>, typ="openshell-ext+jwt"
//	claims: iss="openshell-gateway:<gateway_id>", aud=<exact audience>,
//	        sub, iat, exp, jti, caller_kind in {gateway, supervisor},
//	        sandbox_id (only when caller_kind == supervisor)
//
// Keys are published by the gateway at /.well-known/jwks.json (OKP/Ed25519).
// Tokens are reused until rotation, so jti is NOT treated as single-use.
//
// No third-party JWT library is used: Ed25519 verification is in the Go
// standard library and the token format is small enough to parse directly.
package extauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const ExtensionJWTType = "openshell-ext+jwt"

type Claims struct {
	Issuer     string `json:"iss"`
	Subject    string `json:"sub"`
	IssuedAt   int64  `json:"iat"`
	ExpiresAt  int64  `json:"exp"`
	JTI        string `json:"jti"`
	CallerKind string `json:"caller_kind"`
	SandboxID  string `json:"sandbox_id,omitempty"`
	// aud may be a string or an array in generic JWTs; OpenShell emits a string.
	Audience audience `json:"aud"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*a = []string{s}
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil {
		return err
	}
	*a = l
	return nil
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// Verifier validates extension tokens against a JWKS and expected claims.
type Verifier struct {
	Audience  string // exact match, e.g. urn:openshell:extension:middleware:rl-inspect-fast
	Issuer    string // "openshell-gateway:<gateway_id>"; empty = accept any openshell-gateway:* issuer
	JWKSURL   string // https://gateway/.well-known/jwks.json
	HTTP      *http.Client
	Clock     func() time.Time
	Leeway    time.Duration
	AllowKind map[string]bool // caller kinds accepted; nil = gateway and supervisor

	mu      sync.RWMutex
	keys    map[string]ed25519.PublicKey
	fetched time.Time
}

func NewVerifier(jwksURL, audience, issuer string) *Verifier {
	return &Verifier{
		Audience: audience, Issuer: issuer, JWKSURL: jwksURL,
		HTTP: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Trust only the configured JWKS endpoint, including its transport.
			return http.ErrUseLastResponse
		}},
		Clock:  time.Now,
		Leeway: 30 * time.Second,
	}
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Alg string `json:"alg"`
}

func (v *Verifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(raw)
	}
	if len(keys) == 0 {
		return errors.New("jwks contains no Ed25519 keys")
	}
	v.mu.Lock()
	v.keys, v.fetched = keys, v.Clock()
	v.mu.Unlock()
	return nil
}

func (v *Verifier) key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.RLock()
	k, ok := v.keys[kid]
	stale := v.Clock().Sub(v.fetched) >= 10*time.Minute
	v.mu.RUnlock()
	if ok && !stale {
		return k, nil
	}
	// Unknown kid or stale cache: refetch once (handles key rotation).
	if err := v.refresh(ctx); err != nil {
		return nil, err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

// Verify parses and validates a compact JWS and returns its claims.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, err
	}
	if h.Alg != "EdDSA" {
		return nil, fmt.Errorf("alg %q not allowed", h.Alg)
	}
	if h.Typ != ExtensionJWTType {
		return nil, fmt.Errorf("typ %q is not %s", h.Typ, ExtensionJWTType)
	}
	pub, err := v.key(ctx, h.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errors.New("bad signature")
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var c Claims
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, err
	}
	now := v.Clock()
	if c.ExpiresAt == 0 || now.After(time.Unix(c.ExpiresAt, 0).Add(v.Leeway)) {
		return nil, errors.New("token expired")
	}
	if c.IssuedAt != 0 && time.Unix(c.IssuedAt, 0).After(now.Add(v.Leeway)) {
		return nil, errors.New("token issued in the future")
	}
	if !strings.HasPrefix(c.Issuer, "openshell-gateway:") {
		return nil, fmt.Errorf("issuer %q is not an OpenShell gateway", c.Issuer)
	}
	if v.Issuer != "" && c.Issuer != v.Issuer {
		return nil, fmt.Errorf("issuer %q, expected %q", c.Issuer, v.Issuer)
	}
	if len(c.Audience) != 1 || c.Audience[0] != v.Audience {
		return nil, fmt.Errorf("audience %v, expected %q", []string(c.Audience), v.Audience)
	}
	allowed := v.AllowKind
	if allowed == nil {
		allowed = map[string]bool{"gateway": true, "supervisor": true}
	}
	if !allowed[c.CallerKind] {
		return nil, fmt.Errorf("caller_kind %q not allowed", c.CallerKind)
	}
	if c.CallerKind == "supervisor" && c.SandboxID == "" {
		return nil, errors.New("supervisor token without sandbox_id")
	}
	return &c, nil
}

type ctxKey struct{}

// FromContext returns the verified claims placed by the interceptors.
func FromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*Claims)
	return c, ok
}

func (v *Verifier) authenticate(ctx context.Context) (context.Context, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing authorization")
	}
	tok := strings.TrimSpace(strings.TrimPrefix(vals[0], "Bearer "))
	c, err := v.Verify(ctx, tok)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "extension token rejected: %v", err)
	}
	return context.WithValue(ctx, ctxKey{}, c), nil
}

// UnaryInterceptor enforces the token on unary RPCs.
func (v *Verifier) UnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		ctx, err := v.authenticate(ctx)
		if err != nil {
			return nil, err
		}
		return h(ctx, req)
	}
}

type wrapped struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrapped) Context() context.Context { return w.ctx }

// StreamInterceptor enforces the token on streaming RPCs.
func (v *Verifier) StreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		ctx, err := v.authenticate(ss.Context())
		if err != nil {
			return err
		}
		return h(srv, &wrapped{ss, ctx})
	}
}

// Insecure returns pass-through interceptors for local development with
// allow_insecure_transport = true. Never use in production.
func Insecure() (grpc.UnaryServerInterceptor, grpc.StreamServerInterceptor) {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			return h(ctx, req)
		}, func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			return h(srv, ss)
		}
}
