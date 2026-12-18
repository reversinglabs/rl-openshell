package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"

	ic "github.com/reversinglabs/rl-openshell/gen/interceptorv1"
	openshellv1 "github.com/reversinglabs/rl-openshell/gen/openshellv1"
	sandboxv1 "github.com/reversinglabs/rl-openshell/gen/sandboxv1"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

type repCacheTransport func(*http.Request) (*http.Response, error)

func TestWarnInsecureTransport(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		wantWarn bool
	}{
		{name: "default config with override", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "true"}, wantWarn: true},
		{name: "secure config with override", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "true", "RL_TICLOUD_URL": "https://private-host.test", "RL_GATEWAY_GRPC": "private-gateway:443", "RL_GATEWAY_CA": "/private-ca.pem", "RL_GATEWAY_TOKEN": "private-test-token"}, wantWarn: true},
		{name: "unset flag"},
		{name: "uppercase flag", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "TRUE"}},
		{name: "false flag", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "false"}},
		{name: "numeric flag", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "1"}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			warnInsecureTransport(slog.New(slog.NewJSONHandler(&out, nil)), func(key string) string { return tt.env[key] })
			if !tt.wantWarn {
				if out.Len() != 0 {
					t.Fatalf("unexpected warning: %s", out.String())
				}
				return
			}
			var entry struct {
				Level  string   `json:"level"`
				Checks []string `json:"checks"`
			}
			if err := json.Unmarshal(out.Bytes(), &entry); err != nil || strings.Count(out.String(), "\n") != 1 || entry.Level != "WARN" || len(entry.Checks) != 2 {
				t.Fatalf("expected one WARN naming two checks: %s (error %v)", out.String(), err)
			}
			checks := strings.Join(entry.Checks, " ")
			if entry.Checks[1] != "RL_GATEWAY_GRPC may use plaintext without RL_GATEWAY_CA regardless of RL_GATEWAY_TOKEN" {
				t.Errorf("warning omits tokenless plaintext gateway relaxation: %s", out.String())
			}
			for _, name := range []string{"RL_TICLOUD_URL", "HTTP", "RL_GATEWAY_GRPC", "RL_GATEWAY_TOKEN", "RL_GATEWAY_CA"} {
				if !strings.Contains(checks, name) {
					t.Errorf("warning omits %s: %s", name, out.String())
				}
			}
			if strings.Contains(out.String(), "private-") {
				t.Fatalf("warning exposes configuration: %s", out.String())
			}
		})
	}
}

func TestTransportConfig(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantURL string
		wantTLS bool
		wantErr bool
	}{
		{name: "Helm default empty URL"},
		{name: "https URL", env: map[string]string{"RL_TICLOUD_URL": "https://t1000"}, wantURL: "https://t1000"},
		{name: "http rejected", env: map[string]string{"RL_TICLOUD_URL": "http://t1000"}, wantErr: true},
		{name: "relative URL rejected", env: map[string]string{"RL_TICLOUD_URL": "t1000"}, wantErr: true},
		{name: "missing hostname rejected", env: map[string]string{"RL_TICLOUD_URL": "https://:443"}, wantErr: true},
		{name: "missing host rejected", env: map[string]string{"RL_TICLOUD_URL": "https:///path"}, wantErr: true},
		{name: "http explicitly allowed", env: map[string]string{"RL_TICLOUD_URL": "http://t1000", "RL_ALLOW_INSECURE_TRANSPORT": "true"}, wantURL: "http://t1000"},
		{name: "missing host explicitly allowed", env: map[string]string{"RL_TICLOUD_URL": "https:///path", "RL_ALLOW_INSECURE_TRANSPORT": "true"}, wantURL: "https:///path"},
		{name: "uppercase flag rejected", env: map[string]string{"RL_TICLOUD_URL": "http://t1000", "RL_ALLOW_INSECURE_TRANSPORT": "TRUE"}, wantErr: true},
		{name: "numeric flag rejected", env: map[string]string{"RL_TICLOUD_URL": "http://t1000", "RL_ALLOW_INSECURE_TRANSPORT": "1"}, wantErr: true},
		{name: "padded flag rejected", env: map[string]string{"RL_TICLOUD_URL": "http://t1000", "RL_ALLOW_INSECURE_TRANSPORT": " true "}, wantErr: true},
		{name: "parse error rejected", env: map[string]string{"RL_TICLOUD_URL": "https://%zz"}, wantErr: true},
		{name: "parse error rejected with override", env: map[string]string{"RL_TICLOUD_URL": "https://%zz", "RL_ALLOW_INSECURE_TRANSPORT": "true"}, wantErr: true},
		{name: "gateway token requires CA", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_GATEWAY_TOKEN": "test-token"}, wantErr: true},
		{name: "gateway token with CA", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_GATEWAY_TOKEN": "test-token", "RL_GATEWAY_CA": "/ca.pem"}, wantTLS: true},
		{name: "gateway token explicitly allowed", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_GATEWAY_TOKEN": "test-token", "RL_ALLOW_INSECURE_TRANSPORT": "true"}},
		{name: "gateway token uppercase flag rejected", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_GATEWAY_TOKEN": "test-token", "RL_ALLOW_INSECURE_TRANSPORT": "TRUE"}, wantErr: true},
		{name: "tokenless gateway requires CA", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080"}, wantErr: true},
		{name: "tokenless gateway CA", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_GATEWAY_CA": "/ca.pem"}, wantTLS: true},
		{name: "tokenless gateway explicitly allowed", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_ALLOW_INSECURE_TRANSPORT": "true"}},
		{name: "tokenless gateway uppercase flag rejected", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_ALLOW_INSECURE_TRANSPORT": "TRUE"}, wantErr: true},
		{name: "tokenless gateway numeric flag rejected", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_ALLOW_INSECURE_TRANSPORT": "1"}, wantErr: true},
		{name: "tokenless gateway padded flag rejected", env: map[string]string{"RL_GATEWAY_GRPC": "gateway:8080", "RL_ALLOW_INSECURE_TRANSPORT": " true "}, wantErr: true},
		{name: "unused token preserved", env: map[string]string{"RL_GATEWAY_TOKEN": "test-token"}},
		{name: "unused CA", env: map[string]string{"RL_GATEWAY_CA": "/ca.pem"}, wantTLS: true},
		{name: "both relaxed", env: map[string]string{"RL_TICLOUD_URL": "http://t1000", "RL_GATEWAY_GRPC": "gateway:8080", "RL_GATEWAY_TOKEN": "test-token", "RL_ALLOW_INSECURE_TRANSPORT": "true"}, wantURL: "http://t1000"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			gotURL, gotTLS, err := transportConfig(func(key string) string { return tt.env[key] })
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "RL_ALLOW_INSECURE_TRANSPORT") {
					t.Fatalf("expected transport error naming override, got %v", err)
				}
				return
			}
			if err != nil || gotURL != tt.wantURL || gotTLS != tt.wantTLS {
				t.Fatalf("transportConfig() = (%q, %v, %v), want (%q, %v, nil)", gotURL, gotTLS, err, tt.wantURL, tt.wantTLS)
			}
		})
	}
}

func (f repCacheTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRepCacheConcurrentMissingPreservesPositive(t *testing.T) {
	now := time.Unix(1000, 0)
	s := testServer(t)
	s.repCache = newRepCache(1, func() time.Time { return now })
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(r *http.Request) (*http.Response, error) {
		body := `{"rl":{"entries":[{"requested_network_location":"evil.example","classification":"malicious"}]}}`
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			body = `{"rl":{"entries":[]}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	go func() {
		defer close(done)
		s.reputation(context.Background(), []string{"evil.example"})
	}()
	<-started
	reps, _, _ := s.reputation(context.Background(), []string{"evil.example"})
	if got := reps["evil.example"].Classification; got != "malicious" {
		t.Errorf("concurrent positive lookup = %q, want malicious", got)
	}
	close(release)
	<-done
	reps, _, _ = s.reputation(context.Background(), []string{"evil.example"})
	if got := reps["evil.example"].Classification; got != "malicious" {
		t.Fatalf("late empty response erased live malicious result: got %q", got)
	}
	if calls.Load() != 2 || s.repCache.len() != 1 || s.repCache.missing("evil.example") {
		t.Fatal("live positive must remain cached within the shared bound")
	}
	now = now.Add(time.Hour)
	s.repCache.putMissing("evil.example")
	if !s.repCache.missing("evil.example") || s.repCache.len() != 1 {
		t.Fatal("expired positive must permit a bounded negative replacement")
	}
	now = now.Add(time.Minute)
	if s.repCache.missing("evil.example") {
		t.Fatal("negative replacement survived its TTL")
	}
}

func TestReputationCacheResults(t *testing.T) {
	now := time.Unix(1000, 0)
	s := testServer(t)
	s.repCache = newRepCache(4096, func() time.Time { return now })
	calls := 0
	fail := false
	s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
		calls++
		if fail {
			return nil, fmt.Errorf("backend unavailable")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[{"requested_network_location":"KNOWN.EXAMPLE.","classification":"known"}]}}`)), Header: make(http.Header)}, nil
	})}}
	hosts := []string{"known.example", "missing.example"}
	reps, _, _ := s.reputation(context.Background(), hosts)
	if got := reps["known.example"].Classification; got != "known" {
		t.Fatalf("canonical response classification = %q, want known", got)
	}
	s.reputation(context.Background(), hosts)
	if calls != 1 {
		t.Fatalf("cached positive/negative lookup made %d requests, want 1", calls)
	}
	now = now.Add(time.Minute)
	s.reputation(context.Background(), hosts)
	if calls != 2 {
		t.Fatalf("expired negative lookup made %d requests, want 2", calls)
	}
	fail = true
	s.reputation(context.Background(), []string{"error.example"})
	s.reputation(context.Background(), []string{"error.example"})
	if calls != 4 || s.repCache.missing("error.example") {
		t.Fatalf("failed lookup must remain retryable: calls=%d", calls)
	}
}

func TestRepCacheConcurrent(t *testing.T) {
	c := newRepCache(4096, time.Now)
	var wg sync.WaitGroup
	for worker := 0; worker < 50; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				host := fmt.Sprintf("host-%d-%d.example", worker, i)
				c.put(rlclient.NetworkReputation{RequestedNetworkLocation: host, Classification: "known"})
				c.get(host)
				c.putMissing(host)
				c.missing(host)
				c.len()
			}
		}(worker)
	}
	wg.Wait()
	if got := c.len(); got > 4096 {
		t.Fatalf("cache size = %d, want <=4096", got)
	}
}

func TestRepCacheTTLPerClass(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newRepCache(4096, func() time.Time { return now })
	for _, class := range []string{"malicious", "suspicious", "unknown", "known"} {
		c.put(rlclient.NetworkReputation{RequestedNetworkLocation: class + ".example", Classification: class})
	}
	c.putMissing("Missing.Example.:443")
	if !c.missing("missing.example") {
		t.Fatal("negative cache key was not canonicalized")
	}
	now = now.Add(time.Minute)
	if c.missing("missing.example") {
		t.Fatal("negative entry survived its TTL")
	}
	now = now.Add(4*time.Minute + time.Second)
	for _, class := range []string{"suspicious", "unknown", "known"} {
		if _, ok := c.get(class + ".example"); ok {
			t.Fatalf("%s entry survived 5m1s", class)
		}
	}
	now = time.Unix(1000, 0).Add(59 * time.Minute)
	if _, ok := c.get("MALICIOUS.EXAMPLE.:443"); !ok {
		t.Fatal("malicious entry expired before 1h or key was not canonicalized")
	}
	now = now.Add(time.Minute)
	if _, ok := c.get("malicious.example"); ok {
		t.Fatal("malicious entry survived its TTL")
	}
	c.putMissing("replace.example")
	c.put(rlclient.NetworkReputation{RequestedNetworkLocation: "REPLACE.EXAMPLE.", Classification: "known"})
	if c.missing("replace.example") {
		t.Fatal("positive entry did not replace negative entry")
	}
	if _, ok := c.get("replace.example"); !ok {
		t.Fatal("replacement positive entry missing")
	}
}

func TestRepCacheBound(t *testing.T) {
	c := newRepCache(4096, time.Now)
	for i := 0; i < 4097; i++ {
		c.put(rlclient.NetworkReputation{RequestedNetworkLocation: fmt.Sprintf("host-%d.example", i), Classification: "known"})
	}
	if got := c.len(); got != 4096 {
		t.Fatalf("cache size = %d, want 4096", got)
	}
	if _, ok := c.get("host-0.example"); ok {
		t.Fatal("oldest entry survived overflow")
	}
	c.putMissing("negative.example")
	if c.len() != 4096 || !c.missing("negative.example") {
		t.Fatal("negative entries must share the total bound")
	}
	if _, ok := c.get("host-1.example"); ok {
		t.Fatal("negative insertion did not evict oldest entry")
	}
}

func testServer(t *testing.T) *server {
	t.Helper()
	store, err := verdict.OpenFile(filepath.Join(t.TempDir(), "v.json"))
	if err != nil {
		t.Fatal(err)
	}
	ok := true
	_ = store.Put(&verdict.Verdict{SHA256: "a" + repeat("0", 63), Classification: verdict.Known, Source: verdict.SourceAssure,
		AssurePass: &ok, ArtifactKind: "image", Reference: "registry.corp/agent-base"})
	return &server{log: slog.New(slog.NewTextHandler(os.Stderr, nil)), store: store, audience: "urn:test", repCache: newRepCache(4096, time.Now),
		base: Baseline{RequireApprovedImage: true, MirroredHosts: []string{"pypi.org", "files.pythonhosted.org", "huggingface.co"},
			NetworkMiddlewares: map[string]map[string]any{
				"rl-fast": {"middleware": "rl-inspect-fast", "order": 10, "onError": "fail_closed",
					"endpoints": map[string]any{"include": []any{"**"}}, "config": map[string]any{"path": "fast"}},
			}}}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func eval(t *testing.T, s *server, method, phase string, op map[string]any) *ic.InterceptorResult {
	t.Helper()
	st, err := structpb.NewStruct(op)
	if err != nil {
		t.Fatal(err)
	}
	ev := &ic.InterceptorEvaluation{Service: svc, Method: method}
	if phase == "modify" {
		ev.Phase = &ic.InterceptorEvaluation_ModifyOperation{ModifyOperation: &ic.ModifyOperationEvaluation{ProposedOperation: st}}
	} else {
		ev.Phase = &ic.InterceptorEvaluation_Validate{Validate: &ic.ValidateEvaluation{ProposedOperation: st}}
	}
	res, err := s.Evaluate(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestCreateSandboxInjectsMiddleware(t *testing.T) {
	s := testServer(t)
	res := eval(t, s, "CreateSandbox", "modify", map[string]any{"spec": map[string]any{"policy": map[string]any{"version": 1}}})
	if !res.Allowed || len(res.Patches) != 1 || res.Patches[0].Path != "/spec/policy/networkMiddlewares" {
		t.Fatalf("unexpected patches: %+v", res)
	}
}

func TestCreateSandboxRequiresApprovedDigest(t *testing.T) {
	s := testServer(t)
	policy := map[string]any{"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast"}}}
	res := eval(t, s, "CreateSandbox", "validate", map[string]any{"spec": map[string]any{"policy": policy,
		"template": map[string]any{"image": "registry.corp/agent-base:latest"}}})
	if res.Allowed {
		t.Fatal("tag-only image must be denied")
	}
	res = eval(t, s, "CreateSandbox", "validate", map[string]any{"spec": map[string]any{"policy": policy,
		"template": map[string]any{"image": "registry.corp/agent-base@sha256:a" + repeat("0", 63)}}})
	if !res.Allowed {
		t.Fatalf("approved digest denied: %s", res.Reason)
	}
	res = eval(t, s, "CreateSandbox", "validate", map[string]any{"spec": map[string]any{"policy": policy,
		"template": map[string]any{"image": "registry.corp/agent-base@sha256:b" + repeat("0", 63)}}})
	if res.Allowed || res.LogAnnotations["rl_reason_code"] != "rl_unapproved_image" {
		t.Fatalf("unknown digest allowed: %+v", res)
	}
}

func TestCreateWithAdmissionOffAllowsUnpinned(t *testing.T) {
	s := testServer(t)
	base, err := loadBaseline("../../../deploy/openshell/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	s.base = base
	middlewares := make(map[string]any, len(base.NetworkMiddlewares))
	for key, middleware := range base.NetworkMiddlewares {
		middlewares[key] = middleware
	}
	res := eval(t, s, "CreateSandbox", "validate", map[string]any{"spec": map[string]any{
		"policy":   map[string]any{"networkMiddlewares": middlewares},
		"template": map[string]any{"image": "ubuntu:24.04"},
	}})
	if !res.Allowed {
		t.Fatalf("unpinned image denied with shipped admission setting: %s", res.Reason)
	}
}

func TestEmptyImageDeniedWhenAdmissionOn(t *testing.T) {
	s := testServer(t)
	policy := map[string]any{"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast"}}}
	res := eval(t, s, "CreateSandbox", "validate", map[string]any{"spec": map[string]any{
		"policy":   policy,
		"template": map[string]any{"image": ""},
	}})
	if res.Allowed || res.LogAnnotations["rl_reason_code"] != "rl_unapproved_image" || res.Reason != "rl_unapproved_image: empty image not allowed when image admission enabled" {
		t.Fatalf("empty image must be denied while admission is enabled: %+v", res)
	}
}

func TestUpdateConfigGuards(t *testing.T) {
	s := testServer(t)
	res := eval(t, s, "UpdateConfig", "validate", map[string]any{"settingKey": "proposal_approval_mode",
		"settingValue": map[string]any{"stringValue": "auto"}, "global": true})
	if res.Allowed {
		t.Fatal("auto approval must be denied")
	}
	res = eval(t, s, "UpdateConfig", "validate", map[string]any{"policy": map[string]any{
		"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast", "onError": "fail_open"}}}})
	if res.Allowed {
		t.Fatal("fail_open must be denied")
	}
	res = eval(t, s, "UpdateConfig", "validate", map[string]any{"policy": map[string]any{
		"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast"}},
		"networkPolicies":    map[string]any{"pip": map[string]any{"endpoints": []any{map[string]any{"host": "files.pythonhosted.org", "port": 443}}}}}})
	if res.Allowed {
		t.Fatal("direct PyPI egress must be denied")
	}
	res = eval(t, s, "UpdateConfig", "validate", map[string]any{"policy": map[string]any{
		"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast"}},
		"networkPolicies":    map[string]any{"mirror": map[string]any{"endpoints": []any{map[string]any{"host": "artifactory.corp.internal", "port": 443}}}}}})
	if !res.Allowed {
		t.Fatalf("mirror egress denied: %s", res.Reason)
	}
}

func TestCreateSandboxRejectsMirroredEgress(t *testing.T) {
	s := testServer(t)
	policy := map[string]any{
		"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast"}},
		"networkPolicies": map[string]any{"direct": map[string]any{"endpoints": []any{
			map[string]any{"host": "files.pythonhosted.org", "port": 443},
		}}},
	}
	res := eval(t, s, "CreateSandbox", "validate", map[string]any{"spec": map[string]any{"policy": policy}})
	if res.Allowed || res.LogAnnotations["rl_reason_code"] != "rl_policy_weakened" {
		t.Fatalf("direct mirrored egress: allowed=%v reason=%q", res.Allowed, res.Reason)
	}
}

func TestUpdateConfigCanonicalMirroredHost(t *testing.T) {
	for _, method := range []string{"CreateSandbox", "UpdateConfig"} {
		for _, tc := range []struct {
			host  string
			allow bool
		}{
			{"PyPI.org.", false},
			{"pypi.org:443", false},
			{"user@pypi.org", false},
			{"pypi..org", false},
			{"pypi.org..", false},
			{"*", false},
			{"**", false},
			{"*.org", false},
			{"**.pypi.org", false},
			{"pypi.*", false},
			{"notpypi.org", true},
			{"artifactory.corp.internal", true},
			{"", true},
			{"192.0.2.1", true},
			{"151.101.0.223", true},
			{"192.0.2.1:443", true},
			{"192.0.2.1:443/path", false},
			{"192.0.2.1:443 ", false},
			{"2001:db8::1", true},
			{"[2001:db8::1]", true},
			{"[2001:db8::1]:443", true},
			{"fe80::1%eth0", true},
			{"[fe80::1%eth0]", true},
			{"[fe80::1%eth0]:443", true},
			{"[fe80::1%eth0]:443@pypi.org", false},
			{"[fe80::1%eth0]:é", false},
			{"fe80::1%eth0@host", false},
			{"fe80::1%eth0/path", false},
			{"fe80::1%é", false},
		} {
			t.Run(method+"/"+tc.host, func(t *testing.T) {
				s := testServer(t)
				policy := map[string]any{
					"networkMiddlewares": map[string]any{"rl-fast": map[string]any{"middleware": "rl-inspect-fast"}},
					"networkPolicies": map[string]any{"direct": map[string]any{"endpoints": []any{
						map[string]any{"host": tc.host, "port": 443, "allowed_ips": []any{"192.0.2.0/24"}},
					}}},
				}
				op := map[string]any{"policy": policy}
				if method == "CreateSandbox" {
					op["template"] = map[string]any{"image": "registry.corp/agent-base@sha256:a" + repeat("0", 63)}
					op = map[string]any{"spec": op}
				}
				res := eval(t, s, method, "validate", op)
				if res.Allowed != tc.allow {
					t.Fatalf("allowed=%v, want %v: %s", res.Allowed, tc.allow, res.Reason)
				}
				if !tc.allow && res.LogAnnotations["rl_reason_code"] != "rl_policy_weakened" {
					t.Fatalf("reason code = %q", res.LogAnnotations["rl_reason_code"])
				}
			})
		}
	}
}

func TestApprovalWithoutGatewayClientFailsClosed(t *testing.T) {
	s := testServer(t)
	res := eval(t, s, "ApproveDraftChunk", "validate", map[string]any{"sandbox": "sb", "chunkId": "c1"})
	if res.Allowed {
		t.Fatal("approval must fail closed when proposals cannot be resolved")
	}
}

type fakeGateway struct {
	openshellv1.OpenShellClient
	chunks []*openshellv1.PolicyChunk
	err    error
}

func TestFlagProposalsNotesAllFlaggedHosts(t *testing.T) {
	s := testServer(t)
	s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[{"requested_network_location":"evil.example","classification":"malicious"},{"requested_network_location":"suspicious.example","classification":"suspicious"}]}}`)), Header: make(http.Header)}, nil
	})}}
	op := map[string]any{"proposedChunks": []any{map[string]any{"securityNotes": "existing", "proposedRule": map[string]any{"endpoints": []any{map[string]any{"host": "evil.example"}, map[string]any{"host": "suspicious.example"}}}}}}
	res := s.flagProposals(context.Background(), op)
	if !res.Allowed || len(res.Patches) != 1 || res.Patches[0].Op != "replace" || res.LogAnnotations["rl_flagged_proposals"] != "1" {
		t.Fatalf("unexpected annotation result: %v", res)
	}
	note := res.Patches[0].GetValue().GetStringValue()
	for _, text := range []string{"existing", "evil.example", "suspicious.example"} {
		if !strings.Contains(note, text) {
			t.Errorf("note %q missing %q", note, text)
		}
	}
}

func TestFlagProposalsMarksUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		host   string
		status int
	}{
		{"rate limited", "a.example", http.StatusTooManyRequests},
		{"omitted", "a.example", http.StatusOK},
		{"wildcard", "*.example", http.StatusOK},
		{"empty", "", http.StatusOK},
		{"invalid", "bad/host", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t)
			s.base.DenyMaliciousProposals = true
			s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[]}}`)), Header: make(http.Header)}, nil
			})}}
			var chunks []any
			for i := 0; i < 2; i++ {
				chunks = append(chunks, map[string]any{"proposedRule": map[string]any{"endpoints": []any{map[string]any{"host": tc.host}}}})
			}
			res := s.flagProposals(context.Background(), map[string]any{"proposedChunks": chunks})
			if !res.Allowed || len(res.Patches) != 2 || res.LogAnnotations["rl_unreviewed_proposals"] != "2" {
				t.Fatalf("unavailable proposals not annotated: %v", res)
			}
			for i, patch := range res.Patches {
				if patch.Path != fmt.Sprintf("/proposedChunks/%d/securityNotes", i) || !strings.Contains(patch.GetValue().GetStringValue(), "ReversingLabs: review unavailable for "+tc.host) {
					t.Errorf("unexpected unavailable patch: %v", patch)
				}
			}
		})
	}
}

func TestFlagProposalsKeepsReviewedChunkAvailable(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprintf("cached=%t", cached), func(t *testing.T) {
			s := testServer(t)
			var calls int
			s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[{"requested_network_location":"a.example","classification":"known"}]}}`)), Header: make(http.Header)}, nil
			})}}
			if cached {
				if _, _, err := s.reputation(context.Background(), []string{"a.example"}); err != nil {
					t.Fatal(err)
				}
			}
			var failedEndpoints []any
			for i := 0; i < 100; i++ {
				failedEndpoints = append(failedEndpoints, map[string]any{"host": fmt.Sprintf("z%d.example", i)})
			}
			res := s.flagProposals(context.Background(), map[string]any{"proposedChunks": []any{
				map[string]any{"proposedRule": map[string]any{"endpoints": []any{map[string]any{"host": "a.example"}}}},
				map[string]any{"proposedRule": map[string]any{"endpoints": failedEndpoints}},
			}})
			if !res.Allowed || len(res.Patches) != 1 || res.Patches[0].Path != "/proposedChunks/1/securityNotes" || res.LogAnnotations["rl_unreviewed_proposals"] != "1" {
				t.Fatalf("reviewed chunk marked unavailable: allowed=%t patches=%d annotations=%v", res.Allowed, len(res.Patches), res.LogAnnotations)
			}
		})
	}
}

func TestFlagProposalsDeniesMaliciousPartialAnswer(t *testing.T) {
	s := testServer(t)
	s.base.DenyMaliciousProposals = true
	var calls int
	s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
		calls++
		if calls > 1 {
			return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[{"requested_network_location":"a.example","classification":"malicious"}]}}`)), Header: make(http.Header)}, nil
	})}}
	endpoints := []any{map[string]any{"host": "a.example"}}
	for i := 0; i < 100; i++ {
		endpoints = append(endpoints, map[string]any{"host": fmt.Sprintf("z%d.example", i)})
	}
	res := s.flagProposals(context.Background(), map[string]any{"proposedChunks": []any{map[string]any{"proposedRule": map[string]any{"endpoints": endpoints}}}})
	if calls != 2 || res.Allowed || res.LogAnnotations["rl_reason_code"] != "rl_reputation_denied" {
		t.Fatalf("malicious partial answer must retain denial: calls=%d result=%v", calls, res)
	}
}

func TestFlagProposalsPreservesRawHostAliases(t *testing.T) {
	for _, host := range []string{"EVIL.example", "evil.example.", "EVIL.example."} {
		for _, denyMalicious := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/deny=%t", host, denyMalicious), func(t *testing.T) {
				s := testServer(t)
				s.base.DenyMaliciousProposals = denyMalicious
				var calls atomic.Int32
				s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
					calls.Add(1)
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[{"requested_network_location":"evil.example","classification":"malicious"}]}}`)), Header: make(http.Header)}, nil
				})}}
				op := map[string]any{"proposedChunks": []any{map[string]any{"proposedRule": map[string]any{"endpoints": []any{map[string]any{"host": host}}}}}}
				for attempt := 0; attempt < 2; attempt++ {
					result := s.flagProposals(context.Background(), op)
					if denyMalicious {
						if result.Allowed || result.LogAnnotations["rl_reason_code"] != "rl_reputation_denied" {
							t.Fatalf("attempt %d: malicious proposal was not denied: %v", attempt, result)
						}
					} else if !result.Allowed || len(result.Patches) != 1 || result.LogAnnotations["rl_flagged_proposals"] != "1" || !strings.Contains(result.Patches[0].GetValue().GetStringValue(), host) {
						t.Fatalf("attempt %d: malicious proposal annotation missing: %v", attempt, result)
					}
				}
				if calls.Load() != 1 {
					t.Errorf("cold plus warm-cache evaluations made %d requests; want 1", calls.Load())
				}
			})
		}
	}
}

func (g fakeGateway) GetDraftPolicy(context.Context, *openshellv1.GetDraftPolicyRequest, ...grpc.CallOption) (*openshellv1.GetDraftPolicyResponse, error) {
	return &openshellv1.GetDraftPolicyResponse{Chunks: g.chunks}, g.err
}

func fakeIntel(t *testing.T, replies map[string]string, status int) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		var query struct {
			RL struct {
				Query struct {
					Locations []struct {
						Location string `json:"network_location"`
					} `json:"network_locations"`
				} `json:"query"`
			} `json:"rl"`
		}
		if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
			t.Errorf("decode reputation query: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(query.RL.Query.Locations) > 100 {
			t.Errorf("reputation batch has %d locations", len(query.RL.Query.Locations))
		}
		entries := []rlclient.NetworkReputation{}
		for _, location := range query.RL.Query.Locations {
			for host, classification := range replies {
				if strings.ToLower(strings.TrimSuffix(host, ".")) == location.Location {
					entries = append(entries, rlclient.NetworkReputation{RequestedNetworkLocation: host, Classification: classification})
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rl": map[string]any{"entries": entries}})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestApprovalFailsClosed(t *testing.T) {
	chunk := func(hosts ...string) *openshellv1.PolicyChunk {
		c := &openshellv1.PolicyChunk{Id: "c1", ReviewToken: "reviewed", ProposedRule: &sandboxv1.NetworkPolicyRule{}}
		for _, host := range hosts {
			c.ProposedRule.Endpoints = append(c.ProposedRule.Endpoints, &sandboxv1.NetworkEndpoint{Host: host})
		}
		return c
	}
	emptyIPs := chunk("")
	emptyIPs.ProposedRule.Endpoints[0].AllowedIps = []string{"10.0.0.5"}
	cases := []struct {
		name       string
		chunks     []*openshellv1.PolicyChunk
		ids        []string
		op         map[string]any
		replies    map[string]string
		status     int
		noIntel    bool
		gatewayErr error
		allowed    bool
		code       string
		reasonHost string
	}{
		{name: "no intelligence", noIntel: true},
		{name: "gateway error", gatewayErr: errors.New("unavailable")},
		{name: "rate limited", status: http.StatusTooManyRequests},
		{name: "server error", status: http.StatusInternalServerError},
		{name: "omitted host", chunks: []*openshellv1.PolicyChunk{chunk("a.example", "b.example")}},
		{name: "wildcard", chunks: []*openshellv1.PolicyChunk{chunk("*.evil.example")}, reasonHost: "*.evil.example"},
		{name: "IP literal", chunks: []*openshellv1.PolicyChunk{chunk("10.0.0.5")}, reasonHost: "10.0.0.5"},
		{name: "invalid host", chunks: []*openshellv1.PolicyChunk{chunk("a..example")}, reasonHost: "a..example"},
		{name: "empty host", chunks: []*openshellv1.PolicyChunk{chunk("")}},
		{name: "empty host with allowed IPs", chunks: []*openshellv1.PolicyChunk{emptyIPs}},
		{name: "empty chunk", chunks: []*openshellv1.PolicyChunk{chunk()}},
		{name: "missing chunk", ids: []string{"nope"}},
		{name: "bulk missing chunk", ids: []string{"c1", "nope"}},
		{name: "empty chunk ID list", ids: []string{}},
		{name: "empty chunk ID", ids: []string{""}},
		{name: "canonical malicious echo", chunks: []*openshellv1.PolicyChunk{chunk("EVIL.example.")}, replies: map[string]string{"EVIL.example.": "malicious"}, code: "rl_reputation_denied"},
		{name: "suspicious", replies: map[string]string{"a.example": "suspicious"}, code: "rl_reputation_denied"},
		{name: "unknown", replies: map[string]string{"a.example": "unknown"}, allowed: true},
		{name: "known", allowed: true},
		{name: "other classification", replies: map[string]string{"a.example": "weird"}},
		{name: "empty classification", replies: map[string]string{"a.example": ""}},
		{name: "review token mismatch", op: map[string]any{"reviewToken": "stale"}},
		{name: "review token matches", op: map[string]any{"reviewToken": "reviewed"}, allowed: true},
		{name: "empty request review token", op: map[string]any{"reviewToken": ""}, allowed: true},
		{name: "bulk review token mismatch", op: map[string]any{"approvals": []any{map[string]any{"chunkId": "c1", "reviewToken": "stale"}}}},
		{name: "bulk review token matches", op: map[string]any{"approvals": []any{map[string]any{"chunkId": "c1", "reviewToken": "reviewed"}}}, allowed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t)
			if tc.chunks == nil {
				tc.chunks = []*openshellv1.PolicyChunk{chunk("a.example")}
			}
			if tc.ids == nil {
				tc.ids = []string{"c1"}
			}
			if tc.op == nil {
				tc.op = map[string]any{}
			}
			if tc.replies == nil {
				tc.replies = map[string]string{"a.example": "known"}
			}
			if tc.status == 0 {
				tc.status = http.StatusOK
			}
			s.gateway = fakeGateway{chunks: tc.chunks, err: tc.gatewayErr}
			if !tc.noIntel {
				ts := fakeIntel(t, tc.replies, tc.status)
				s.intel = rlclient.NewIntelligence("u", "p")
				s.intel.BaseURL = ts.URL
			}
			result := s.validateApproval(context.Background(), tc.op, tc.ids)
			code := tc.code
			if !tc.allowed && code == "" {
				code = "rl_reviewer_unavailable"
			}
			if result.Allowed != tc.allowed || result.LogAnnotations["rl_reason_code"] != code {
				t.Fatalf("allowed=%v code=%q reason=%q; want allowed=%v code=%q", result.Allowed, result.LogAnnotations["rl_reason_code"], result.Reason, tc.allowed, code)
			}
			if tc.allowed && result.LogAnnotations["rl_reviewed_hosts"] != "1" {
				t.Errorf("reviewed hosts = %q", result.LogAnnotations["rl_reviewed_hosts"])
			}
			if tc.reasonHost != "" && !strings.Contains(result.Reason, tc.reasonHost) {
				t.Errorf("reason %q omits host %q", result.Reason, tc.reasonHost)
			}
		})
	}
	t.Run("150 hosts batch at 100", func(t *testing.T) {
		s := testServer(t)
		var hosts []string
		replies := map[string]string{}
		for i := 0; i < 150; i++ {
			h := fmt.Sprintf("h%d.example", i)
			hosts = append(hosts, h)
			replies[h] = "known"
		}
		ts := fakeIntel(t, replies, http.StatusOK)
		var calls atomic.Int32
		handler := ts.Config.Handler
		ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read batch query: %v", err)
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			var query map[string]any
			if err := json.Unmarshal(body, &query); err != nil {
				t.Errorf("decode batch query: %v", err)
			}
			locations := query["rl"].(map[string]any)["query"].(map[string]any)["network_locations"].([]any)
			want := 100
			if calls.Add(1) == 2 {
				want = 50
			}
			if len(locations) != want {
				t.Errorf("batch has %d locations; want %d", len(locations), want)
			}
			handler.ServeHTTP(w, r)
		})
		s.intel = rlclient.NewIntelligence("u", "p")
		s.intel.BaseURL = ts.URL
		s.gateway = fakeGateway{chunks: []*openshellv1.PolicyChunk{chunk(hosts...)}}
		result := s.validateApproval(context.Background(), nil, []string{"c1"})
		if !result.Allowed || result.LogAnnotations["rl_reviewed_hosts"] != "150" || calls.Load() != 2 {
			t.Fatalf("allowed=%v reviewed=%q calls=%d reason=%q", result.Allowed, result.LogAnnotations["rl_reviewed_hosts"], calls.Load(), result.Reason)
		}
	})
	for _, failure := range []string{"HTTP500", "omission"} {
		t.Run("150 hosts second batch "+failure, func(t *testing.T) {
			s := testServer(t)
			var hosts []string
			for i := 0; i < 150; i++ {
				hosts = append(hosts, fmt.Sprintf("h%d.example", i))
			}
			var calls atomic.Int32
			s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(r *http.Request) (*http.Response, error) {
				var query struct {
					RL struct {
						Query struct {
							Locations []struct {
								Location string `json:"network_location"`
							} `json:"network_locations"`
						} `json:"query"`
					} `json:"rl"`
				}
				if err := json.NewDecoder(r.Body).Decode(&query); err != nil {
					t.Fatalf("decode reputation query: %v", err)
				}
				call := calls.Add(1)
				want := 100
				if call >= 2 {
					want = 50
				}
				if len(query.RL.Query.Locations) != want {
					t.Errorf("batch %d has %d hosts; want %d", call, len(query.RL.Query.Locations), want)
				}
				if call == 2 {
					if failure == "omission" {
						return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[]}}`)), Header: make(http.Header)}, nil
					}
					return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("unavailable")), Header: make(http.Header)}, nil
				}
				var entries []rlclient.NetworkReputation
				for _, location := range query.RL.Query.Locations {
					entries = append(entries, rlclient.NetworkReputation{RequestedNetworkLocation: location.Location, Classification: "known"})
				}
				body, err := json.Marshal(map[string]any{"rl": map[string]any{"entries": entries}})
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header)}, nil
			})}}
			s.gateway = fakeGateway{chunks: []*openshellv1.PolicyChunk{chunk(hosts...)}}
			result := s.validateApproval(context.Background(), nil, []string{"c1"})
			if result.Allowed || result.LogAnnotations["rl_reason_code"] != "rl_reviewer_unavailable" || calls.Load() != 2 {
				t.Fatalf("allowed=%v code=%q calls=%d reason=%q", result.Allowed, result.LogAnnotations["rl_reason_code"], calls.Load(), result.Reason)
			}
			wantCached := 100
			if failure == "omission" {
				wantCached = 150
			}
			if s.repCache.len() != wantCached {
				t.Errorf("cache has %d entries; want %d", s.repCache.len(), wantCached)
			}
			if failure == "HTTP500" {
				retry := s.validateApproval(context.Background(), nil, []string{"c1"})
				if !retry.Allowed || retry.LogAnnotations["rl_reviewed_hosts"] != "150" || calls.Load() != 3 {
					t.Fatalf("failed batch must remain retryable: allowed=%v reviewed=%q calls=%d reason=%q", retry.Allowed, retry.LogAnnotations["rl_reviewed_hosts"], calls.Load(), retry.Reason)
				}
			}
		})
	}
	t.Run("empty draft review token", func(t *testing.T) {
		s := testServer(t)
		s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"rl":{"entries":[{"requested_network_location":"a.example","classification":"known"}]}}`)), Header: make(http.Header)}, nil
		})}}
		c := chunk("a.example")
		c.ReviewToken = ""
		s.gateway = fakeGateway{chunks: []*openshellv1.PolicyChunk{c}}
		result := s.validateApproval(context.Background(), map[string]any{"reviewToken": "provided"}, []string{"c1"})
		if !result.Allowed || result.LogAnnotations["rl_reviewed_hosts"] != "1" {
			t.Fatalf("empty draft token must not deny a nonempty request token: %v", result)
		}
	})
	t.Run("lookup context expires", func(t *testing.T) {
		s := testServer(t)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer ts.Close()
		s.intel = rlclient.NewIntelligence("u", "p")
		s.intel.BaseURL = ts.URL
		s.gateway = fakeGateway{chunks: []*openshellv1.PolicyChunk{chunk("a.example")}}
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		result := s.validateApproval(ctx, nil, []string{"c1"})
		if result.Allowed || result.LogAnnotations["rl_reason_code"] != "rl_reviewer_unavailable" {
			t.Fatalf("deadline result=%v", result)
		}
		if result.LogAnnotations["rl_review_budget_exceeded"] != "true" {
			t.Fatalf("expired budget annotation missing: %v", result)
		}
	})
}

func TestReviewBudgetCapped(t *testing.T) {
	for _, tc := range []struct {
		name     string
		incoming time.Duration
		want     time.Duration
	}{
		{name: "no incoming deadline", want: 400 * time.Millisecond},
		{name: "incoming 200ms", incoming: 200 * time.Millisecond, want: 150 * time.Millisecond},
		{name: "incoming 1s", incoming: time.Second, want: 400 * time.Millisecond},
		{name: "incoming shorter than margin", incoming: 20 * time.Millisecond, want: -30 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			start := time.Now()
			if tc.incoming != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, start.Add(tc.incoming))
				defer cancel()
			}
			budget, cancel := reviewBudget(ctx)
			defer cancel()
			deadline, ok := budget.Deadline()
			if !ok || deadline.After(time.Now().Add(tc.want)) {
				t.Fatalf("budget deadline=%v, want at most %v from now", deadline, tc.want)
			}
			if incoming, ok := ctx.Deadline(); ok && deadline.After(incoming.Add(-50*time.Millisecond)) {
				t.Fatalf("budget deadline=%v, want <= incoming deadline minus 50ms", deadline)
			}
		})
	}
}

type budgetGateway struct {
	fakeGateway
	delay    time.Duration
	deadline time.Time
}

func (g *budgetGateway) GetDraftPolicy(ctx context.Context, req *openshellv1.GetDraftPolicyRequest, opts ...grpc.CallOption) (*openshellv1.GetDraftPolicyResponse, error) {
	g.deadline, _ = ctx.Deadline()
	timer := time.NewTimer(g.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return g.fakeGateway.GetDraftPolicy(ctx, req, opts...)
	}
}

func TestApprovalFailsClosedReviewBudget(t *testing.T) {
	for _, tc := range []struct {
		name         string
		gatewayDelay time.Duration
		wantLookup   bool
	}{
		{name: "slow gateway", gatewayDelay: time.Second},
		{name: "slow reputation shares gateway budget", gatewayDelay: 100 * time.Millisecond, wantLookup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t)
			gateway := &budgetGateway{delay: tc.gatewayDelay, fakeGateway: fakeGateway{chunks: []*openshellv1.PolicyChunk{{
				Id: "c1", ProposedRule: &sandboxv1.NetworkPolicyRule{Endpoints: []*sandboxv1.NetworkEndpoint{{Host: "a.example"}}},
			}}}}
			s.gateway = gateway
			var lookupDeadline time.Time
			s.intel = &rlclient.Intelligence{BaseURL: "http://reputation.test", HTTP: &http.Client{Transport: repCacheTransport(func(r *http.Request) (*http.Response, error) {
				lookupDeadline, _ = r.Context().Deadline()
				<-r.Context().Done()
				return nil, r.Context().Err()
			})}}
			start := time.Now()
			result := s.validateApproval(context.Background(), nil, []string{"c1"})
			if result.Allowed || result.LogAnnotations["rl_reason_code"] != "rl_reviewer_unavailable" || result.LogAnnotations["rl_review_budget_exceeded"] != "true" {
				t.Fatalf("expired budget result=%v", result)
			}
			if elapsed := time.Since(start); elapsed > 550*time.Millisecond {
				t.Fatalf("review exceeded 400ms budget plus scheduler margin: %v", elapsed)
			}
			if gateway.deadline.IsZero() || gateway.deadline.After(start.Add(450*time.Millisecond)) {
				t.Fatalf("gateway deadline=%v, want review budget", gateway.deadline)
			}
			if tc.wantLookup && !lookupDeadline.Equal(gateway.deadline) {
				t.Fatalf("gateway and reputation deadlines differ: %v vs %v", gateway.deadline, lookupDeadline)
			}
		})
	}
}
