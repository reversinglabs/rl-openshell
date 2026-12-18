package rlclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type insightRoundTripper func(*http.Request) (*http.Response, error)

func (f insightRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestInsightRedirectTransport(t *testing.T) {
	for _, tc := range []struct {
		name          string
		schemes       []string
		status        int
		allowInsecure bool
		wantCalls     int
		wantErr       bool
	}{
		{"https_to_http_307", []string{"https", "http"}, http.StatusTemporaryRedirect, false, 1, true},
		{"https_to_http_308", []string{"https", "http"}, http.StatusPermanentRedirect, false, 1, true},
		{"https_to_http_302", []string{"https", "http"}, http.StatusFound, false, 1, true},
		{"https_chain_to_http", []string{"https", "https", "http"}, http.StatusTemporaryRedirect, false, 2, true},
		{"https_chain_to_http_302", []string{"https", "https", "http"}, http.StatusFound, false, 2, true},
		{"https_chain_to_http_308", []string{"https", "https", "http"}, http.StatusPermanentRedirect, false, 2, true},
		{"http_upgrade_then_downgrade", []string{"http", "https", "http"}, http.StatusTemporaryRedirect, false, 2, true},
		{"https_chain", []string{"https", "https", "https"}, http.StatusTemporaryRedirect, false, 3, false},
		{"http_baseline", []string{"http", "http"}, http.StatusTemporaryRedirect, false, 2, false},
		{"opt_in_307", []string{"https", "http"}, http.StatusTemporaryRedirect, true, 2, false},
		{"opt_in_308", []string{"https", "http"}, http.StatusPermanentRedirect, true, 2, false},
		{"opt_in_302", []string{"https", "http"}, http.StatusFound, true, 2, false},
		{"opt_in_chain", []string{"https", "https", "http"}, http.StatusTemporaryRedirect, true, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewInsight(tc.schemes[0]+"://insight.test", time.Second)
			if tc.allowInsecure {
				client = NewInsight(client.BaseURL, time.Second, true)
			}
			calls := 0
			client.HTTP.Transport = insightRoundTripper(func(req *http.Request) (*http.Response, error) {
				step := calls
				calls++
				if req.URL.Scheme != tc.schemes[step] {
					t.Fatalf("scheme = %q, want %q", req.URL.Scheme, tc.schemes[step])
				}
				if step > 0 && tc.status == http.StatusFound {
					if req.Method != http.MethodGet || req.Body != nil {
						t.Fatalf("302 redirect method=%q body=%v, want GET without a body", req.Method, req.Body)
					}
				} else {
					body, err := io.ReadAll(req.Body)
					if err != nil || string(body) != "sample-bytes" || req.Method != http.MethodPost {
						t.Fatalf("method=%q body=%q err=%v", req.Method, body, err)
					}
				}
				if user, password, ok := req.BasicAuth(); !ok || user != "operator" || password != "fixture" {
					t.Fatal("expected request credentials")
				}
				response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"classification":"OK"}`)), Request: req}
				if calls < len(tc.schemes) {
					response.StatusCode = tc.status
					response.Header.Set("Location", tc.schemes[calls]+"://insight.test/redirect")
				}
				return response, nil
			})
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, client.BaseURL+"/check-sample/upload", strings.NewReader("sample-bytes"))
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth("operator", "fixture")
			response, err := client.HTTP.Do(req)
			if response != nil {
				response.Body.Close()
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v, wantErr=%v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Fatalf("requests sent=%d, want %d", calls, tc.wantCalls)
			}
		})
	}
}

func TestInsightRedirectLimit(t *testing.T) {
	client := NewInsight("https://insight.test", time.Second, false)
	calls := 0
	client.HTTP.Transport = insightRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {"https://insight.test/redirect"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	_, err := client.CheckUpload(context.Background(), []byte("sample-bytes"))
	if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Fatalf("error=%v, want redirect limit error", err)
	}
	if calls != 10 {
		t.Fatalf("requests sent=%d, want 10", calls)
	}
}

func TestInsightHTTPSRedirectStripsCrossHostCredentials(t *testing.T) {
	client := NewInsight("https://insight.test", time.Second)
	calls := 0
	client.HTTP.Transport = insightRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			if req.Header.Get("Authorization") == "" {
				t.Fatal("missing initial authorization")
			}
			return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {"https://other.test/redirect"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}
		if req.Header.Get("Authorization") != "" {
			t.Fatal("credentials forwarded to another host")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	req, err := http.NewRequest(http.MethodGet, client.BaseURL+"/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("operator", "fixture")
	response, err := client.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if calls != 2 {
		t.Fatalf("requests sent=%d, want 2", calls)
	}
}

func TestInsightEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"complete", `{"classification":"OK"}`, false},
		{"malicious_partial", `{"classification":"malicious","errors":["unpack failed"]}`, false},
		{"malformed", `{"classification":`, true},
		{"missing", `{}`, true},
		{"unexpected", `{"classification":"clean"}`, true},
		{"errors", `{"classification":"OK","errors":["unpack failed"]}`, true},
		{"partial", `{"classification":"OK","analysis_information":{"partial_unpacking":true}}`, true},
		{"invalid_coverage", `{"classification":"OK","analysis_information":{"partial_unpacking":"false"}}`, true},
		{"oversized", `{"classification":"OK","padding":"` + strings.Repeat("x", 1<<20) + `"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
			defer s.Close()
			_, err := NewInsight(s.URL, time.Second).Scan(context.Background(), []byte("test"), "test")
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
