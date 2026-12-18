package admission

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"
)

// Snapshots must come from the caller's trusted registration/key store and
// remain immutable during verification, including their maps and public keys.
// This verifier establishes a stable identity only; it grants no authorization.
type registrationSnapshot struct {
	id                string
	active            bool
	revoked           bool
	certificateSHA256 map[[32]byte]struct{}
}

type signingKeySnapshot struct {
	kid         string
	publicKey   *ecdsa.PublicKey
	active      bool
	revoked     bool
	acceptFrom  time.Time
	acceptUntil time.Time
	retiredAt   *time.Time
}

var errAccessToken = errors.New("invalid access token or identity binding")

func verifyAccessToken(compact string, peer *x509.Certificate, registration registrationSnapshot, key signingKeySnapshot, now time.Time) (string, error) {
	// Bound all compact input, including nested JSON, to 16 KiB before parsing.
	if len(compact) == 0 || len(compact) > 16*1024 || !registration.active || registration.revoked || registration.id == "" {
		return "", errAccessToken
	}
	if !key.active || key.revoked || key.kid == "" || key.publicKey == nil ||
		key.publicKey.Curve != elliptic.P256() || key.publicKey.X == nil || key.publicKey.Y == nil ||
		!elliptic.P256().IsOnCurve(key.publicKey.X, key.publicKey.Y) ||
		!key.acceptFrom.Before(key.acceptUntil) || now.Before(key.acceptFrom) || !now.Before(key.acceptUntil) {
		return "", errAccessToken
	}
	// Sub saturates for distant dates; unlike integer deadline addition this
	// cannot wrap and accidentally extend a retired key's acceptance window.
	if key.retiredAt != nil && !now.Before(*key.retiredAt) && now.Sub(*key.retiredAt) >= 10*time.Minute {
		return "", errAccessToken
	}
	// The caller must already have verified this actual TLS peer against its CA.
	// Parse Raw to avoid trusting contradictory mutable certificate metadata.
	if peer == nil || len(peer.Raw) == 0 {
		return "", errAccessToken
	}
	if _, ok := registration.certificateSHA256[sha256.Sum256(peer.Raw)]; !ok {
		return "", errAccessToken
	}
	certificate, err := x509.ParseCertificate(peer.Raw)
	if err != nil || !certificate.NotBefore.Before(certificate.NotAfter) ||
		certificate.NotAfter.Sub(certificate.NotBefore) > time.Hour ||
		now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
		return "", errAccessToken
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", errAccessToken
	}
	decoded := make([][]byte, 3)
	for i, part := range parts {
		decoded[i], err = base64.RawURLEncoding.Strict().DecodeString(part)
		// DecodeString tolerates CR/LF; canonical re-encoding also rejects them.
		if err != nil || len(decoded[i]) == 0 || base64.RawURLEncoding.EncodeToString(decoded[i]) != part {
			return "", errAccessToken
		}
	}
	header, err := identityJSONObject(decoded[0])
	if err != nil {
		return "", errAccessToken
	}
	for _, forbidden := range []string{"crit", "jku", "jwk", "x5u", "x5c", "b64"} {
		if _, exists := header[forbidden]; exists {
			return "", errAccessToken
		}
	}
	if !identityStringEquals(header, "alg", "ES256") || !identityStringEquals(header, "kid", key.kid) || len(decoded[2]) != 64 {
		return "", errAccessToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key.publicKey, digest[:], new(big.Int).SetBytes(decoded[2][:32]), new(big.Int).SetBytes(decoded[2][32:])) {
		return "", errAccessToken
	}
	claims, err := identityJSONObject(decoded[1])
	if err != nil || !identityStringEquals(claims, "iss", "urn:rl-openshell:admission:v1") ||
		!identityStringEquals(claims, "aud", "urn:rl-openshell:admission-api:v1") || !identityStringEquals(claims, "sub", registration.id) {
		return "", errAccessToken
	}
	var jti string
	if json.Unmarshal(claims["jti"], &jti) != nil || jti == "" {
		return "", errAccessToken
	}
	iat, okIAT := identityInteger(claims["iat"])
	nbf, okNBF := identityInteger(claims["nbf"])
	exp, okEXP := identityInteger(claims["exp"])
	// Ordered signed endpoints followed by unsigned subtraction preserve even
	// the full int64 span without signed overflow.
	if !okIAT || !okNBF || !okEXP || iat > nbf || nbf >= exp || uint64(exp)-uint64(iat) > 600 ||
		iat > now.Unix() || nbf > now.Unix() || exp <= now.Unix() {
		return "", errAccessToken
	}
	return registration.id, nil
}

func identityStringEquals(object map[string]json.RawMessage, name, want string) bool {
	var value string
	return json.Unmarshal(object[name], &value) == nil && value == want
}

func identityInteger(raw json.RawMessage) (int64, bool) {
	var value int64
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &value) != nil {
		return 0, false
	}
	return value, true
}

// encoding/json normally accepts duplicate members. Walk every object first,
// including unknown nested values, so no parser can select a different value.
func identityJSONObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, errAccessToken
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := identityJSONValue(decoder); err != nil {
		return nil, errAccessToken
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errAccessToken
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return nil, errAccessToken
	}
	return object, nil
}

func identityJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := token.(string)
			if !ok {
				return errAccessToken
			}
			if _, duplicate := seen[name]; duplicate {
				return errAccessToken
			}
			seen[name] = struct{}{}
			if err := identityJSONValue(decoder); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := identityJSONValue(decoder); err != nil {
				return err
			}
		}
	default:
		return errAccessToken
	}
	_, err = decoder.Token() // Decoder enforces the matching closing delimiter.
	return err
}
