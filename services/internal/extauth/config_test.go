package extauth

import "testing"

func TestServerVerifierRequiresSecureConfiguration(t *testing.T) {
	base := map[string]string{"RL_GATEWAY_JWKS_URL": "https://gateway/.well-known/jwks.json", "RL_GATEWAY_ISSUER": "openshell-gateway:test", "RL_TLS_CERT": "cert.pem", "RL_TLS_KEY": "key.pem"}
	for _, tc := range []struct {
		name, field, value, audience string
		wantErr, dev                 bool
	}{
		{"secure", "", "", "aud", false, false},
		{"missing_jwks", "RL_GATEWAY_JWKS_URL", "", "aud", true, false},
		{"http_jwks", "RL_GATEWAY_JWKS_URL", "http://gateway/jwks", "aud", true, false},
		{"missing_issuer", "RL_GATEWAY_ISSUER", "", "aud", true, false},
		{"wrong_issuer", "RL_GATEWAY_ISSUER", "other", "aud", true, false},
		{"missing_audience", "", "", "", true, false},
		{"missing_tls", "RL_TLS_CERT", "", "aud", true, false},
		{"missing_key", "RL_TLS_KEY", "", "aud", true, false},
		{"invalid_opt_in", "RL_ALLOW_INSECURE_DEV_AUTH", "yes", "aud", true, false},
		{"explicit_development", "", "", "aud", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{}
			if !tc.dev {
				for k, v := range base {
					values[k] = v
				}
			} else {
				values["RL_ALLOW_INSECURE_DEV_AUTH"] = "true"
			}
			if tc.field != "" {
				values[tc.field] = tc.value
			}
			v, err := ServerVerifier(tc.audience, func(k string) string { return values[k] })
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v wantErr=%v", err, tc.wantErr)
			}
			if err == nil && (v == nil) != tc.dev {
				t.Fatalf("insecure=%v dev=%v", v == nil, tc.dev)
			}
		})
	}
}
