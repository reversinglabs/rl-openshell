package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These probes establish prerequisites for a later upload, not full RL E2E.
// Explicit private configuration avoids importing product credentials into tests.
type rlProductEndpoint struct {
	URL         string `json:"url"`
	DialAddress string `json:"dial_address"`
	Certificate string `json:"certificate"`
	TokenFile   string `json:"token_file"`
}

func privateProbeFile(t *testing.T, path string) []byte {
	t.Helper()
	if !filepath.IsAbs(path) {
		t.Fatal("product preflight requires absolute private file paths")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		t.Fatal("product preflight file must be a regular private file with no group/other permissions")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("cannot read private product preflight file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1048577))
	if err != nil || len(data) > 1048576 {
		t.Fatal("private product preflight file exceeds its bounded input contract")
	}
	return data
}

func productPreflight(t *testing.T, name, readiness string) (*http.Client, rlProductEndpoint) {
	t.Helper()
	if os.Getenv("OPENSHELL_RL_E2E") != "1" {
		t.Skip("live product preflight; set OPENSHELL_RL_E2E=1 and OPENSHELL_RL_E2E_CONFIG")
	}
	var config map[string]rlProductEndpoint
	if json.Unmarshal(privateProbeFile(t, os.Getenv("OPENSHELL_RL_E2E_CONFIG")), &config) != nil {
		t.Fatal("invalid private product preflight configuration")
	}
	ep, ok := config[name]
	if !ok {
		t.Fatalf("%s private preflight configuration is required", name)
	}
	origin, err := url.Parse(ep.URL)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		t.Fatal("product preflight requires an HTTPS origin")
	}
	ip, port, err := net.SplitHostPort(ep.DialAddress)
	if err != nil || net.ParseIP(ip) == nil || port == "" {
		t.Fatal("product preflight requires an explicit original appliance IP and port")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(privateProbeFile(t, ep.Certificate)) {
		t.Fatal("invalid explicitly trusted public product certificate")
	}
	wantPort := origin.Port()
	if wantPort == "" {
		wantPort = "443"
	}
	if port != wantPort {
		t.Fatal("product preflight destination port must match its HTTPS origin")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != net.JoinHostPort(origin.Hostname(), wantPort) {
				return nil, fmt.Errorf("unexpected product preflight destination")
			}
			return dialer.DialContext(ctx, network, ep.DialAddress)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	probe := func(path, token string) (int, []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(ep.URL, "/")+path, nil)
		if err != nil {
			t.Fatal("cannot construct product preflight request")
		}
		if token != "" {
			req.Header.Set("Authorization", "Token "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			var hostname x509.HostnameError
			var authority x509.UnknownAuthorityError
			var invalid x509.CertificateInvalidError
			switch {
			case errors.As(err, &hostname):
				t.Fatal("product TLS certificate does not match origin or lacks a valid SAN; no upload attempted")
			case errors.As(err, &authority):
				t.Fatal("product TLS certificate chain is not trusted; no upload attempted")
			case errors.As(err, &invalid):
				t.Fatal("product TLS certificate is invalid; no upload attempted")
			}
			t.Fatal("product preflight transport failed; no upload attempted")
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 8193))
		if err != nil || len(body) > 8192 {
			t.Fatal("product preflight response exceeds its bounded JSON contract")
		}
		return res.StatusCode, body
	}
	code, readinessBody := probe(readiness, "")
	if code != http.StatusOK {
		t.Fatalf("%s readiness returned HTTP %d; require 200 before upload", name, code)
	}
	if name == "detect" {
		var ready struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(readinessBody, &ready) != nil || ready.Status != "OK" {
			t.Fatal("Detect readiness did not report its installed OK status")
		}
	}
	// Verify that the product distinguishes unauthenticated and authorized reads
	// for an overwhelmingly likely absent local-only sample, without creating one.
	if name == "analyze" {
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			t.Fatal("cannot create private product probe identity")
		}
		hash := sha1.Sum(nonce[:])
		path := "/api/samples/v3/" + hex.EncodeToString(hash[:]) + "/classification/?localonly=1"
		for _, token := range []string{"", "openshell-invalid-test-token"} {
			if code, _ := probe(path, token); code != http.StatusUnauthorized && code != http.StatusForbidden {
				t.Fatalf("Analyze negative auth control returned HTTP %d; require 401 or 403", code)
			}
		}
		token := strings.TrimSpace(string(privateProbeFile(t, ep.TokenFile)))
		if token == "" || strings.ContainsAny(token, "\r\n") {
			t.Fatal("Analyze private token is invalid")
		}
		code, body := probe(path, token)
		var absent struct {
			Message   string `json:"message"`
			HashValue string `json:"hash_value"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &absent) != nil ||
			absent.Message != "Hash not found." || absent.HashValue != hex.EncodeToString(hash[:]) {
			t.Fatalf("Analyze authenticated absent-sample control returned HTTP %d without its exact missing-hash result", code)
		}
	}
	return client, ep
}

func TestAnalyzeProductPreflight(t *testing.T) {
	productPreflight(t, "analyze", "/api/system-version/")
}

func TestDetectProductPreflight(t *testing.T) {
	// Qualified from the installed ts-probes route and nginx /api/status/ mapping.
	productPreflight(t, "detect", "/api/status/v1/readiness")
}
