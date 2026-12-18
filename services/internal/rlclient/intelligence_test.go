package rlclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type intelligenceRoundTripper func(*http.Request) (*http.Response, error)

func (f intelligenceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestIntelligenceRedirectTransport(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, tc := range []struct {
			name          string
			schemes       []string
			wantCalls     int
			wantErr       bool
			allowInsecure []bool
		}{
			{"downgrade", []string{"https", "http"}, 1, true, nil},
			{"chain_downgrade", []string{"https", "https", "http"}, 2, true, nil},
			{"upgrade_then_downgrade", []string{"http", "https", "http"}, 2, true, nil},
			{"safe_https", []string{"https", "https", "https"}, 3, false, nil},
			{"http_baseline", []string{"http", "http"}, 2, false, nil},
			{"explicit_false", []string{"https", "http"}, 1, true, []bool{false}},
			{"opt_in", []string{"https", "http"}, 2, false, []bool{true}},
			{"opt_in_chain", []string{"https", "https", "http"}, 3, false, []bool{true}},
			{"opt_in_upgrade_then_downgrade", []string{"http", "https", "http"}, 3, false, []bool{true}},
		} {
			t.Run(fmt.Sprintf("%d/%s", status, tc.name), func(t *testing.T) {
				client := NewIntelligence("operator", "fixture", tc.allowInsecure...)
				client.BaseURL = tc.schemes[0] + "://intelligence.test"
				if client.HTTP.Timeout != 10*time.Second {
					t.Fatalf("timeout = %s, want 10s", client.HTTP.Timeout)
				}
				calls := 0
				client.HTTP.Transport = intelligenceRoundTripper(func(req *http.Request) (*http.Response, error) {
					step := calls
					calls++
					if calls > tc.wantCalls {
						t.Fatalf("request reached forbidden redirect target: %s", req.URL)
					}
					if req.URL.Scheme != tc.schemes[step] {
						t.Fatalf("scheme = %q, want %q", req.URL.Scheme, tc.schemes[step])
					}
					if user, pass, ok := req.BasicAuth(); !ok || user != "operator" || pass != "fixture" {
						t.Fatal("expected Basic Authorization on same-host request")
					}
					if step > 0 && (status == 301 || status == 302 || status == 303) {
						if req.Method != http.MethodGet || req.Body != nil {
							t.Fatalf("redirect method=%s body=%v, want GET without body", req.Method, req.Body)
						}
					} else {
						body, err := io.ReadAll(req.Body)
						if err != nil || req.Method != http.MethodPost || string(body) != "private-query" {
							t.Fatalf("method=%s body=%q err=%v", req.Method, body, err)
						}
					}
					response := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}
					if calls < len(tc.schemes) {
						response.StatusCode = status
						response.Header.Set("Location", tc.schemes[calls]+"://intelligence.test/redirect")
					}
					return response, nil
				})
				_, _, err := client.req(context.Background(), http.MethodPost, "/query", []byte("private-query"), "application/json")
				if (err != nil) != tc.wantErr {
					t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
				}
				if tc.wantErr && !strings.Contains(err.Error(), "RL_ALLOW_INSECURE_TRANSPORT=true") {
					t.Fatalf("error = %v, want insecure transport guidance", err)
				}
				if calls != tc.wantCalls {
					t.Fatalf("requests = %d, want %d", calls, tc.wantCalls)
				}
			})
		}
	}
}

func TestIntelligenceRedirectLimit(t *testing.T) {
	for _, allowInsecure := range []bool{false, true} {
		for _, redirects := range []int{9, 10} {
			t.Run(fmt.Sprintf("allow_%v/redirects_%d", allowInsecure, redirects), func(t *testing.T) {
				client := NewIntelligence("operator", "fixture", allowInsecure)
				calls := 0
				client.HTTP.Transport = intelligenceRoundTripper(func(req *http.Request) (*http.Response, error) {
					calls++
					response := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}
					if calls <= redirects {
						response.StatusCode = http.StatusTemporaryRedirect
						response.Header.Set("Location", "/redirect")
					}
					return response, nil
				})
				_, _, err := client.req(context.Background(), http.MethodGet, "/query", nil, "")
				if redirects == 9 && (err != nil || calls != 10) {
					t.Fatalf("requests = %d, error = %v, want 10 requests and no error", calls, err)
				}
				if redirects == 10 && (err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") || calls != 10) {
					t.Fatalf("requests = %d, error = %v, want 10 requests and redirect limit", calls, err)
				}
			})
		}
	}
}

func TestIntelligenceRedirectStripsCrossHostAuthorization(t *testing.T) {
	for _, targetScheme := range []string{"https", "http"} {
		t.Run(targetScheme, func(t *testing.T) {
			client := NewIntelligence("operator", "fixture", targetScheme == "http")
			calls := 0
			client.HTTP.Transport = intelligenceRoundTripper(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 && req.Header.Get("Authorization") == "" {
					t.Fatal("missing initial Authorization")
				}
				if calls > 1 && req.Header.Get("Authorization") != "" {
					t.Fatal("Authorization forwarded to unrelated host")
				}
				response := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}
				if calls == 1 {
					response.StatusCode = http.StatusTemporaryRedirect
					response.Header.Set("Location", targetScheme+"://other.test/redirect")
				}
				return response, nil
			})
			_, _, err := client.req(context.Background(), http.MethodPost, "/query", []byte("private-query"), "application/json")
			if err != nil || calls != 2 {
				t.Fatalf("requests = %d, error = %v, want 2 requests and no error", calls, err)
			}
		})
	}
}

func TestIntelligenceRedirectErrorRedactsURL(t *testing.T) {
	for _, tc := range []struct {
		name, location string
		wantPolicy     bool
	}{
		{"same_host", "http://redirect-user:redirect-password@intelligence.test/private-path?private=redirect-query", true},
		{"cross_host", "http://redirect-user:redirect-password@other.test/private-path?private=redirect-query", true},
		{"mixed_case_scheme", "HtTp://redirect-user:redirect-password@other.test/private-path?private=redirect-query", true},
		{"malformed_fragment", "http://redirect-user:redirect-password@other.test/private-path?private=redirect-query#%zz", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewIntelligence("operator", "fixture")
			calls := 0
			client.HTTP.Transport = intelligenceRoundTripper(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					t.Fatal("credentials/body reached forbidden redirect target")
				}
				return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": []string{tc.location}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
			})
			_, _, err := client.req(context.Background(), http.MethodPost, "/query", []byte("private-query-body"), "application/json")
			if err == nil || calls != 1 {
				t.Fatalf("requests = %d, error = %v, want blocked downgrade", calls, err)
			}
			if tc.wantPolicy && !strings.Contains(err.Error(), "RL_ALLOW_INSECURE_TRANSPORT=true") {
				t.Fatalf("error = %v, want insecure transport guidance", err)
			}
			var logged bytes.Buffer
			slog.New(slog.NewTextHandler(&logged, nil)).Error("request failed", "err", err)
			for _, sensitive := range []string{"redirect-user", "redirect-password", "private-path", "redirect-query", "private-query-body"} {
				if strings.Contains(err.Error(), sensitive) || strings.Contains(logged.String(), sensitive) {
					t.Errorf("request error exposes synthetic sensitive value %q", sensitive)
				}
			}
			var requestErr *url.Error
			if !errors.As(err, &requestErr) || !strings.EqualFold(requestErr.Op, http.MethodPost) {
				t.Fatalf("request error type/operation lost: %T %v", err, err)
			}
		})
	}
}

type intelligenceTemporaryError struct{}

func (intelligenceTemporaryError) Error() string   { return "synthetic-private-error" }
func (intelligenceTemporaryError) Timeout() bool   { return true }
func (intelligenceTemporaryError) Temporary() bool { return true }

func TestIntelligenceRequestErrorSemantics(t *testing.T) {
	for _, tc := range []struct {
		name               string
		cause              error
		timeout, temporary bool
	}{
		{"canceled", context.Canceled, false, false},
		{"deadline", context.DeadlineExceeded, true, true},
		{"temporary", intelligenceTemporaryError{}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewIntelligence("operator", "fixture")
			client.HTTP.Transport = intelligenceRoundTripper(func(*http.Request) (*http.Response, error) {
				return nil, tc.cause
			})
			_, _, err := client.req(context.Background(), http.MethodGet, "/query", nil, "")
			var requestErr *url.Error
			if !errors.Is(err, tc.cause) || !errors.As(err, &requestErr) {
				t.Fatalf("request error lost cause or URL error type: %v", err)
			}
			if requestErr.Timeout() != tc.timeout || requestErr.Temporary() != tc.temporary {
				t.Fatalf("Timeout() = %v, Temporary() = %v for %v", requestErr.Timeout(), requestErr.Temporary(), tc.cause)
			}
			if strings.Contains(err.Error(), "synthetic-private-error") {
				t.Fatal("request error exposes nested cause text")
			}
		})
	}
}
