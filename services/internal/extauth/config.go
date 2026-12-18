package extauth

import (
	"fmt"
	"net/url"
	"strings"
)

// ServerVerifier returns nil only for an explicitly unauthenticated lab server.
// The caller still loads the TLS files; nonempty paths alone do not prove TLS.
func ServerVerifier(audience string, getenv func(string) string) (*Verifier, error) {
	dev := getenv("RL_ALLOW_INSECURE_DEV_AUTH")
	if dev != "" && dev != "false" && dev != "true" {
		return nil, fmt.Errorf("RL_ALLOW_INSECURE_DEV_AUTH must be true or false")
	}
	cert, key := getenv("RL_TLS_CERT"), getenv("RL_TLS_KEY")
	if (cert == "") != (key == "") {
		return nil, fmt.Errorf("RL_TLS_CERT and RL_TLS_KEY must be configured together")
	}
	jwks, issuer := getenv("RL_GATEWAY_JWKS_URL"), getenv("RL_GATEWAY_ISSUER")
	if dev == "true" && jwks == "" {
		return nil, nil
	}
	u, err := url.Parse(jwks)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("RL_GATEWAY_JWKS_URL must be an HTTPS URL; unauthenticated lab startup requires RL_ALLOW_INSECURE_DEV_AUTH=true")
	}
	if !strings.HasPrefix(issuer, "openshell-gateway:") || strings.TrimPrefix(issuer, "openshell-gateway:") == "" {
		return nil, fmt.Errorf("RL_GATEWAY_ISSUER must name an exact openshell-gateway:<gateway_id> issuer")
	}
	if audience == "" {
		return nil, fmt.Errorf("extension audience is required")
	}
	if cert == "" {
		return nil, fmt.Errorf("authenticated startup requires RL_TLS_CERT and RL_TLS_KEY")
	}
	return NewVerifier(jwks, audience, issuer), nil
}
