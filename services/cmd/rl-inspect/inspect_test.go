package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"github.com/reversinglabs/rl-openshell/internal/extproto"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

func TestInsightConfig(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		wantURL  string
		wantDeep time.Duration
		wantErr  bool
	}{
		{name: "default http rejected", wantErr: true},
		{name: "explicit http relaxation", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "true"}, wantURL: "http://insight:8000", wantDeep: 4 * time.Second},
		{name: "https", env: map[string]string{"RL_INSIGHT_URL": "https://fie"}, wantURL: "https://fie", wantDeep: 4 * time.Second},
		{name: "custom timeout", env: map[string]string{"RL_INSIGHT_URL": "https://fie", "RL_DEEP_TIMEOUT_S": "3"}, wantURL: "https://fie", wantDeep: 3 * time.Second},
		{name: "flag must be exact", env: map[string]string{"RL_ALLOW_INSECURE_TRANSPORT": "TRUE"}, wantErr: true},
		{name: "missing https host", env: map[string]string{"RL_INSIGHT_URL": "https:///fie"}, wantErr: true},
		{name: "missing https hostname with port", env: map[string]string{"RL_INSIGHT_URL": "https://:443"}, wantErr: true},
		{name: "unsupported scheme", env: map[string]string{"RL_INSIGHT_URL": "ftp://fie"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url, deep, err := insightConfig(func(key string) string { return tt.env[key] })
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "RL_ALLOW_INSECURE_TRANSPORT") {
					t.Fatalf("error = %v; want RL_ALLOW_INSECURE_TRANSPORT configuration error", err)
				}
				return
			}
			if err != nil || url != tt.wantURL || deep != tt.wantDeep {
				t.Fatalf("insightConfig = (%q, %s, %v); want (%q, %s, nil)", url, deep, err, tt.wantURL, tt.wantDeep)
			}
		})
	}
}

// fakeInsight answers /check-sample/hash and /scan like FIE does.
func fakeInsight(t *testing.T, maliciousSHA1 string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/check-sample/hash/sha1/"):
			if maliciousSHA1 != "" && strings.HasSuffix(r.URL.Path, maliciousSHA1) {
				_ = json.NewEncoder(w).Encode(map[string]any{"classification": "malicious",
					"threat_details": map[string]string{"platform": "Win32", "type": "Trojan", "threat_name": "Win32.Trojan.Test"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"classification": "OK"})
		case r.URL.Path == "/scan":
			_ = json.NewEncoder(w).Encode(map[string]any{"classification": "OK", "file_type": "Text/Plain"})
		default:
			w.WriteHeader(404)
		}
	}))
}

func newTestServer(t *testing.T, insightURL string) *server {
	t.Helper()
	store, err := verdict.OpenFile(filepath.Join(t.TempDir(), "v.json"))
	if err != nil {
		t.Fatal(err)
	}
	eng := &engine{insight: rlclient.NewInsight(insightURL, 2*time.Second), store: store, fastTimeout: 500 * time.Millisecond,
		log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	return &server{eng: eng, audience: "urn:openshell:extension:middleware:test", deepTimeout: 5 * time.Second}
}

func cfg(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newTestServerWithLog(t *testing.T, insightURL string, buf *bytes.Buffer) *server {
	t.Helper()
	s := newTestServer(t, insightURL)
	if buf != nil {
		s.eng.log = slog.New(slog.NewJSONHandler(buf, nil))
	}
	return s
}

func evidenceLog(t *testing.T, buf *bytes.Buffer, message string) map[string]any {
	t.Helper()
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["msg"] == message {
			return record
		}
	}
	t.Fatalf("missing %s evidence log", message)
	return nil
}

func TestTypeDeniedBodyIsHashed(t *testing.T) {
	var buf bytes.Buffer
	s := newTestServerWithLog(t, "http://127.0.0.1:0", &buf)
	body := append([]byte("MZ"), make([]byte, 200)...)
	res, err := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{
		Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Body: body,
		Context: &mw.RequestContext{RequestId: "r1", SandboxId: "sb1"}, Target: &mw.HttpRequestTarget{Host: "api.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	_, want := hashes(body)
	if res.Decision != mw.Decision_DECISION_DENY || res.ReasonCode != rcTypeDenied || res.Metadata["rl_sha256"] != want {
		t.Fatalf("want hashed type denial, got %+v", res)
	}
	log := evidenceLog(t, &buf, "http_request")
	if log["rl_sha256"] != want || log["sandbox_id"] != "sb1" || log["request_id"] != "r1" {
		t.Fatalf("incomplete request evidence: %+v", log)
	}
	if got := s.eng.evaluate(context.Background(), &Config{}, nil, "empty").metadata["rl_sha256"]; got != "" {
		t.Fatalf("empty body acquired hash %q", got)
	}
}

func TestInvalidEvidenceCannotAuthorize(t *testing.T) {
	for _, response := range []string{`{}`, `{"classification":"OK","errors":["failed"]}`, `{"classification":"OK","analysis_information":{"partial_unpacking":true}}`} {
		t.Run(response, func(t *testing.T) {
			fie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(response)) }))
			defer fie.Close()
			s := newTestServer(t, fie.URL)
			body := []byte("plain test content")
			_, hash := hashes(body)
			// Historical positive records must never bypass fresh evidence.
			if err := s.eng.store.Put(&verdict.Verdict{SHA256: hash, Classification: verdict.Known, Source: verdict.SourceInsight}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				o := s.eng.evaluate(context.Background(), &Config{Path: "deep", Mode: "enforce"}, body, "test")
				if !o.deny || o.reasonCode != rcUnknownHold {
					t.Fatalf("invalid evidence authorized: %+v", o)
				}
			}
		})
	}
}

func TestHashOKDoesNotProveGoodware(t *testing.T) {
	fie := fakeInsight(t, "")
	defer fie.Close()
	s := newTestServer(t, fie.URL)
	o := s.eng.evaluate(context.Background(), &Config{Path: "fast", Mode: "enforce", AllowUnknown: false}, []byte("test"), "test")
	if !o.deny || o.reasonCode != rcUnknownHold {
		t.Fatalf("negative lookup authorized: %+v", o)
	}
}

func TestDescribeNegotiates(t *testing.T) {
	s := newTestServer(t, "http://127.0.0.1:0")
	man, err := s.Describe(context.Background(), &mw.MiddlewareDescribeRequest{
		Gateway: extproto.Metadata(extproto.MiddlewareContract, "openshell/gateway", "test")})
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Bindings) != 2 || man.ExpectedAudience == "" {
		t.Fatalf("unexpected manifest: %+v", man)
	}
	if _, err := s.Describe(context.Background(), &mw.MiddlewareDescribeRequest{
		Gateway: extproto.Metadata("openshell.compute.contract", "openshell/gateway", "test")}); err == nil {
		t.Fatal("expected FAILED_PRECONDITION on wrong contract")
	}
}

func TestValidateConfigRejectsUnknownKeys(t *testing.T) {
	s := newTestServer(t, "http://127.0.0.1:0")
	r, _ := s.ValidateConfig(context.Background(), &mw.ValidateConfigRequest{Config: cfg(t, map[string]any{"bogus": 1})})
	if r.Valid {
		t.Fatal("unknown key accepted")
	}
	r, _ = s.ValidateConfig(context.Background(), &mw.ValidateConfigRequest{Config: cfg(t, map[string]any{"mode": "observe", "path": "deep", "deny_types": []any{"executable"}})})
	if !r.Valid {
		t.Fatalf("valid config rejected: %s", r.Reason)
	}
}

func TestTypePolicyDeniesExecutable(t *testing.T) {
	srv := fakeInsight(t, "")
	defer srv.Close()
	s := newTestServer(t, srv.URL)
	pe := append([]byte("MZ"), make([]byte, 200)...)
	res, err := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{
		Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Body: pe,
		Context: &mw.RequestContext{RequestId: "r1", SandboxId: "sb1"}, Target: &mw.HttpRequestTarget{Host: "api.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != mw.Decision_DECISION_DENY || res.ReasonCode != rcTypeDenied {
		t.Fatalf("want deny rl_type_denied, got %v %s", res.Decision, res.ReasonCode)
	}
}

func TestObserveModeNeverDenies(t *testing.T) {
	srv := fakeInsight(t, "")
	defer srv.Close()
	s := newTestServer(t, srv.URL)
	pe := append([]byte("MZ"), make([]byte, 200)...)
	res, _ := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{
		Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Body: pe,
		Config: cfg(t, map[string]any{"mode": "observe"}), Context: &mw.RequestContext{RequestId: "r2"}})
	if res.Decision != mw.Decision_DECISION_ALLOW || res.Metadata["rl_would_deny"] != rcTypeDenied {
		t.Fatalf("observe mode should allow with would_deny metadata: %+v", res)
	}
}

func TestMaliciousHashDenied(t *testing.T) {
	body := []byte("hello malicious world\n")
	s1, _ := hashes(body)
	srv := fakeInsight(t, s1)
	defer srv.Close()
	s := newTestServer(t, srv.URL)
	res, _ := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{
		Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Body: body,
		Context: &mw.RequestContext{RequestId: "r3"}})
	if res.Decision != mw.Decision_DECISION_DENY || res.ReasonCode != rcMalicious {
		t.Fatalf("want rl_malicious, got %v %s", res.Decision, res.ReasonCode)
	}
	// second call answers from the verdict store without Insight
	srv.Close()
	res, _ = s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{
		Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Body: body,
		Context: &mw.RequestContext{RequestId: "r4"}})
	if res.ReasonCode != rcMalicious {
		t.Fatalf("verdict store miss: %+v", res)
	}
}

func TestDeepPathScansUnknown(t *testing.T) {
	srv := fakeInsight(t, "")
	defer srv.Close()
	s := newTestServer(t, srv.URL)
	res, _ := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{
		Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Body: []byte("plain text body"),
		Config: cfg(t, map[string]any{"path": "deep"}), Context: &mw.RequestContext{RequestId: "r5"}})
	if res.Decision != mw.Decision_DECISION_ALLOW || res.Metadata["rl_classification"] != "known" {
		t.Fatalf("deep path should classify via /scan: %+v", res)
	}
}

func TestReasonCodesAreValid(t *testing.T) {
	for _, c := range []string{rcMalicious, rcSuspicious, rcTypeDenied, rcUnknownHold, rcUninspectable, rcOversize} {
		if len(c) == 0 || len(c) > 64 || c[0] < 'a' || c[0] > 'z' {
			t.Fatalf("bad reason code %q", c)
		}
		for _, ch := range c {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_') {
				t.Fatalf("bad char in %q", c)
			}
		}
	}
}

func TestParseConfigLookupErrorDefaults(t *testing.T) {
	for _, m := range []map[string]any{nil, {"path": "deep"}, {"on_lookup_error": "allow"}, {"on_lookup_error": "hold"}} {
		var raw *structpb.Struct
		if m != nil {
			raw = cfg(t, m)
		}
		c, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		want := "allow"
		if m["on_lookup_error"] == "hold" {
			want = "hold"
		}
		if c.OnLookupError != want {
			t.Fatalf("config %v: want OnLookupError=%s, got %+v", m, want, c)
		}
	}
	for _, value := range []any{"maybe", "", true, float64(1), nil} {
		if _, err := ParseConfig(cfg(t, map[string]any{"on_lookup_error": value})); err == nil {
			t.Fatalf("accepted invalid on_lookup_error=%v", value)
		}
	}
}

func TestLookupErrorModes(t *testing.T) {
	for _, tc := range []struct {
		name, mode, path, lookupMode string
		timeout, deny, scan          bool
	}{
		{"allow", "enforce", "fast", "", false, false, false},
		{"hold", "enforce", "fast", "hold", false, true, false},
		{"observe", "observe", "fast", "hold", false, false, false},
		{"timeout_allow", "enforce", "fast", "", true, false, false},
		{"timeout_hold", "enforce", "fast", "hold", true, true, false},
		{"deep", "enforce", "deep", "hold", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var scanned atomic.Bool
			fie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/scan" {
					scanned.Store(true)
					_, _ = w.Write([]byte(`{"classification":"OK","file_type":"Text/Plain"}`))
					return
				}
				if tc.timeout {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer fie.Close()
			s := newTestServer(t, fie.URL)
			s.eng.fastTimeout = 10 * time.Millisecond
			m := map[string]any{"mode": tc.mode, "path": tc.path}
			if tc.lookupMode != "" {
				m["on_lookup_error"] = tc.lookupMode
			}
			c, err := ParseConfig(cfg(t, m))
			if err != nil {
				t.Fatal(err)
			}
			o := s.eng.evaluate(context.Background(), c, []byte("plain text"), "lookup-error-test")
			if o.deny != tc.deny || (tc.deny && (o.reasonCode != rcUnknownHold || o.reason != "hash lookup unavailable")) {
				t.Fatalf("unexpected outcome: %+v", o)
			}
			if tc.mode == "observe" && o.metadata["rl_would_deny"] != rcUnknownHold {
				t.Fatalf("missing observe conversion: %+v", o)
			}
			if o.metadata["rl_lookup_error"] != "true" {
				t.Fatalf("missing lookup error metadata: %+v", o)
			}
			found := false
			for _, f := range o.findings {
				if f.Type == "rl.lookup_unavailable" && f.Severity == "medium" {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing lookup unavailable finding: %+v", o)
			}
			if scanned.Load() != tc.scan {
				t.Fatalf("scan=%v, want %v", scanned.Load(), tc.scan)
			}
		})
	}
}

func TestShippedBaselineLookupModes(t *testing.T) {
	var first []byte
	for _, path := range []string{"../../../deploy/openshell/baseline.json", "../../../deploy/helm/rl-openshell/files/baseline.json"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = b
		} else if string(first) != string(b) {
			t.Fatal("baseline copies differ")
		}
		var policy struct {
			Middlewares map[string]struct {
				Config map[string]any `json:"config"`
			} `json:"networkMiddlewares"`
		}
		if err := json.Unmarshal(b, &policy); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"rl-fast", "rl-deep"} {
			m := policy.Middlewares[key].Config
			if _, exists := m["on_lookup_error"]; exists {
				t.Fatalf("%s: shipped baseline must omit on_lookup_error", key)
			}
			if m["mode"] != "observe" {
				t.Fatalf("%s: shipped mode must be observe", key)
			}
			c, err := ParseConfig(cfg(t, m))
			if err != nil {
				t.Fatal(err)
			}
			if c.OnLookupError != "allow" {
				t.Fatalf("%s: missing default allow", key)
			}
		}
	}
}
