package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

func TestIndicatorsExtractsHashesHosts(t *testing.T) {
	sha256 := strings.Repeat("A", 64)
	sha1 := strings.Repeat("B", 40)
	got256, got1, hosts := indicators(map[string]any{
		"sha256": sha256,
		"sha1":   sha1,
		"url":    "https://evil.example/path",
		"peer":   "10.1.2.3",
	})

	if len(got256) != 1 || got256[0] != strings.ToLower(sha256) {
		t.Errorf("SHA-256 indicators = %v, want [%s]", got256, strings.ToLower(sha256))
	}
	if len(got1) != 1 || got1[0] != strings.ToLower(sha1) {
		t.Errorf("SHA-1 indicators = %v, want [%s]", got1, strings.ToLower(sha1))
	}
	if !contains(hosts, "evil.example") {
		t.Errorf("hosts = %v, want evil.example", hosts)
	}
	if contains(hosts, "10.1.2.3") {
		t.Errorf("hosts = %v, must exclude private IP 10.1.2.3", hosts)
	}
}

func TestIndicatorsSkipsPrivateRanges(t *testing.T) {
	for _, ip := range []string{
		"10.0.0.1", "10.255.255.255", "127.0.0.1", "127.255.255.255",
		"172.16.0.0", "172.20.1.1", "172.31.255.255", "192.168.0.0",
		"192.168.255.255", "169.254.0.0", "169.254.1.1", "169.254.255.255",
		"100.64.0.0", "100.64.0.1", "100.127.255.255", "999.1.1.1",
	} {
		t.Run(ip, func(t *testing.T) {
			_, _, hosts := indicators(map[string]any{"peer": ip})
			if len(hosts) != 0 {
				t.Errorf("hosts = %v, must exclude %s", hosts, ip)
			}
		})
	}
	for _, ip := range []string{"8.8.8.8", "172.15.255.255", "172.32.0.0", "100.63.255.255", "100.128.0.0", "169.253.255.255", "169.255.0.0"} {
		_, _, hosts := indicators(map[string]any{"peer": ip})
		if !contains(hosts, ip) {
			t.Errorf("hosts = %v, want public IP %s", hosts, ip)
		}
	}
}

func TestIndicatorsSkipsFilenames(t *testing.T) {
	for _, suffix := range []string{"csv", "txt", "json", "log", "pdf", "zip", "tar", "gz", "exe", "dll", "py", "js", "sh", "bin", "md", "yaml", "yml", "xml", "html"} {
		t.Run(suffix, func(t *testing.T) {
			_, _, hosts := indicators(map[string]any{"name": "SAFE-report." + strings.ToUpper(suffix)})
			if len(hosts) != 0 {
				t.Errorf("hosts = %v, must exclude filename suffix %s", hosts, suffix)
			}
		})
	}
	_, _, hosts := indicators(map[string]any{"url": "https://report.csv.example/path"})
	if !contains(hosts, "report.csv.example") {
		t.Errorf("hosts = %v, want hostname with non-final file label", hosts)
	}
}

func TestIndicatorsSkipsCorpSuffix(t *testing.T) {
	t.Setenv("RL_ENRICH_PRIVATE_SUFFIXES", " .CORP.Example. , other.example, , invalid..example ")
	suffixes := parsePrivateSuffixes(os.Getenv("RL_ENRICH_PRIVATE_SUFFIXES"))
	for _, host := range []string{"git.corp.example", "CORP.Example.", "git.other.example", "node.local", "NODE.INTERNAL."} {
		_, _, hosts := indicators(map[string]any{"host": host}, suffixes...)
		if len(hosts) != 0 {
			t.Errorf("hosts = %v, must exclude private suffix %s", hosts, host)
		}
	}
	for _, host := range []string{"notcorp.example", "corp.example.public", "public.example"} {
		_, _, hosts := indicators(map[string]any{"host": host}, suffixes...)
		if !contains(hosts, host) {
			t.Errorf("hosts = %v, want unrelated host %s", hosts, host)
		}
	}
	_, _, hosts := indicators(map[string]any{"host": "PUBLIC.Example."})
	if !contains(hosts, "public.example") {
		t.Errorf("hosts = %v, want canonical public.example", hosts)
	}
}

func TestIndicatorsSkipsSingleLabel(t *testing.T) {
	_, _, hosts := indicators(map[string]any{"host": "buildserver"})
	if len(hosts) != 0 {
		t.Errorf("hosts = %v, must exclude single-label hostname", hosts)
	}
}

func TestEnrichSkipsPrivateIndicators(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "unexpected private indicator", http.StatusInternalServerError)
	}))
	defer server.Close()
	intel := rlclient.NewIntelligence("", "")
	intel.BaseURL = server.URL
	e := &enricher{intel: intel, privateSuffixes: parsePrivateSuffixes("corp.example"), ttl: time.Minute, cache: map[string]cacheEntry{}, log: quietLogger()}
	e.enrich(context.Background(), map[string]any{"hosts": []any{"git.corp.example", "172.20.1.1", "node.local", "safe-report.csv", "buildserver"}})
	if calls != 0 {
		t.Errorf("Intelligence requests = %d, want no requests for private indicators", calls)
	}
}

func TestIndicatorsRejectsNetworkFragments(t *testing.T) {
	for _, tc := range []struct{ value, suffix string }{
		{"fc00::8.8.8.8", ""},
		{"fe80::8.8.8.8", ""},
		{"fe80::1%secret.example", ""},
		{"https://alice.smith@node.internal/", ""},
		{"secret.corp.example1", "corp.example1"},
		{"secret.corp.example-prod", "corp.example-prod"},
		{"1.8.8.8.8", ""},
	} {
		t.Run(tc.value, func(t *testing.T) {
			_, _, hosts := indicators(map[string]any{"value": tc.value + " public.example 8.8.4.4"}, parsePrivateSuffixes(tc.suffix)...)
			if len(hosts) != 2 || !contains(hosts, "public.example") || !contains(hosts, "8.8.4.4") {
				t.Errorf("hosts = %v, want only unrelated public.example and 8.8.4.4", hosts)
			}
		})
	}
}

func TestEnrichSendsOnlyPublicNetworkTokens(t *testing.T) {
	var gotHosts []string
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			RL struct {
				Query struct {
					NetworkLocations []struct {
						NetworkLocation string `json:"network_location"`
					} `json:"network_locations"`
					Private bool `json:"private"`
				} `json:"query"`
			} `json:"rl"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if !body.RL.Query.Private {
			t.Error("request private flag = false, want true")
		}
		for _, location := range body.RL.Query.NetworkLocations {
			gotHosts = append(gotHosts, location.NetworkLocation)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	intel := rlclient.NewIntelligence("", "")
	intel.BaseURL = server.URL
	e := &enricher{intel: intel, privateSuffixes: parsePrivateSuffixes("corp.example1,corp.example-prod"), ttl: time.Minute, cache: map[string]cacheEntry{}, log: quietLogger()}
	e.enrich(context.Background(), map[string]any{"value": "fc00::8.8.8.8 fe80::8.8.8.8 fe80::1%secret.example fe80::1%iface=secret.example fe80::1%iface[secret.example] fe80::1%iface,secret.example alice.smith=department@node.internal https://alice.smith@node.internal/ secret.corp.example1 secret.corp.example-prod 1.8.8.8.8 public.example 8.8.4.4"})
	if calls != 1 || len(gotHosts) != 2 || !contains(gotHosts, "public.example") || !contains(gotHosts, "8.8.4.4") {
		t.Errorf("requests = %d, network locations = %v, want one request with only public.example and 8.8.4.4", calls, gotHosts)
	}
}

func TestIndicatorsRetainsCompleteNetworkTokens(t *testing.T) {
	for _, value := range []string{"https://alice.smith@PUBLIC.Example./path", "PUBLIC.Example.:443", "public.example", "https://public.example/path/secret.example"} {
		_, _, hosts := indicators(map[string]any{"value": value})
		if len(hosts) != 1 || hosts[0] != "public.example" {
			t.Errorf("indicators(%q) = %v, want only public.example", value, hosts)
		}
	}
}

func TestIndicatorsRetainsUnstructuredPublicTokens(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  []string
	}{
		{"host=public.example", []string{"public.example"}},
		{"url=https://public.example/path", []string{"public.example"}},
		{"public.example,8.8.4.4", []string{"public.example", "8.8.4.4"}},
		{"[public.example]", []string{"public.example"}},
		{"host=secret.corp.example1,public.example [fe80::8.8.8.8] url=https://alice.smith,other.name@node.internal/path fe80::1%secret.example 8.8.4.4 1.8.8.8.8", []string{"public.example", "8.8.4.4"}},
	} {
		t.Run(tc.value, func(t *testing.T) {
			_, _, hosts := indicators(map[string]any{"message": tc.value}, parsePrivateSuffixes("corp.example1")...)
			if len(hosts) != len(tc.want) {
				t.Fatalf("hosts = %v, want %v", hosts, tc.want)
			}
			for _, want := range tc.want {
				if !contains(hosts, want) {
					t.Errorf("hosts = %v, want %s", hosts, want)
				}
			}
		})
	}
}

func TestIndicatorsSkipsAmbiguousScopedAndUserinfoTokens(t *testing.T) {
	for _, token := range []string{
		"fe80::1%iface=secret.example",
		"fe80::1%iface[secret.example]",
		"fe80::1%iface,secret.example",
		"fe80::1%iface=secret.example,8.8.4.4",
		"alice.smith=department@node.internal",
		"alice.smith,department@node.internal",
		"https://[fe80::1%25iface=secret.example]/",
	} {
		t.Run(token, func(t *testing.T) {
			_, _, hosts := indicators(map[string]any{"message": token + " public.example 1.1.1.1"})
			if len(hosts) != 2 || !contains(hosts, "public.example") || !contains(hosts, "1.1.1.1") {
				t.Errorf("hosts = %v, want only unrelated public.example and 1.1.1.1", hosts)
			}
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	for _, ip := range []string{"::1", "fc00::1", "fdff::1", "fe80::1", "::ffff:100.64.0.1"} {
		if !isPrivateIP(ip) {
			t.Errorf("isPrivateIP(%q) = false", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888", "999.1.1.1", "not-an-ip"} {
		if isPrivateIP(ip) {
			t.Errorf("isPrivateIP(%q) = true", ip)
		}
	}
}

func TestEnrichShapeAndSeverity(t *testing.T) {
	for _, tc := range []struct {
		name, status, worst, severity string
	}{
		{name: "suspicious", status: "SUSPICIOUS", worst: "suspicious", severity: "medium"},
		{name: "malicious", status: "MALICIOUS", worst: "malicious", severity: "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sha256 := strings.Repeat("a", 64)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/databrowser/malware_presence/bulk_query/json" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rl": map[string]any{"entries": []any{map[string]any{
						"status":       tc.status,
						"threat_name":  "test-threat",
						"threat_level": 3,
						"trust_factor": 20,
						"query_hash":   map[string]string{"sha256": sha256},
					}}},
				})
			}))
			defer server.Close()

			intel := rlclient.NewIntelligence("", "")
			intel.BaseURL = server.URL
			e := &enricher{intel: intel, ttl: time.Minute, cache: map[string]cacheEntry{}, log: quietLogger()}
			event := map[string]any{"sha256": sha256}
			got := e.enrich(context.Background(), event)

			rl, ok := got["rl"].(map[string]any)
			if !ok {
				t.Fatalf("event rl value = %T, want map[string]any", got["rl"])
			}
			files, ok := rl["files"].(map[string]any)
			if !ok {
				t.Fatalf("rl.files value = %T, want map[string]any", rl["files"])
			}
			file, ok := files[sha256].(map[string]any)
			if !ok {
				t.Fatalf("rl.files[%q] value = %T, want map[string]any", sha256, files[sha256])
			}
			if file["classification"] != strings.ToLower(tc.status) {
				t.Errorf("classification = %v, want %s", file["classification"], strings.ToLower(tc.status))
			}
			if rl["worst"] != tc.worst {
				t.Errorf("rl.worst = %v, want %s", rl["worst"], tc.worst)
			}
			if rl["severity_suggestion"] != tc.severity {
				t.Errorf("severity_suggestion = %v, want %s", rl["severity_suggestion"], tc.severity)
			}
		})
	}
}

func TestEnrichForwardsOnIntelFailure(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "unavailable", http.StatusInternalServerError)
	}))
	defer server.Close()

	intel := rlclient.NewIntelligence("", "")
	intel.BaseURL = server.URL
	e := &enricher{intel: intel, ttl: time.Minute, cache: map[string]cacheEntry{}, log: quietLogger()}
	event := map[string]any{"sha256": strings.Repeat("a", 64), "event_id": "evt-1"}
	got := e.enrich(context.Background(), event)

	if calls != 1 {
		t.Fatalf("Intelligence requests = %d, want 1", calls)
	}
	if got["event_id"] != "evt-1" {
		t.Errorf("event_id = %v, want evt-1", got["event_id"])
	}
	rl, ok := got["rl"].(map[string]any)
	if !ok {
		t.Fatalf("event rl value = %T, want map[string]any", got["rl"])
	}
	if rl["worst"] != "unknown" {
		t.Errorf("rl.worst = %v, want unknown", rl["worst"])
	}
}

func TestRevokeCallsWebhook(t *testing.T) {
	var calls int
	var payload map[string]any
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			t.Errorf("webhook method = %s, want POST", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode webhook payload: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	store, err := verdict.OpenFile(t.TempDir() + "/verdicts.json")
	if err != nil {
		t.Fatalf("open verdict store: %v", err)
	}
	v := &verdict.Verdict{SHA256: strings.Repeat("a", 64), SHA1: strings.Repeat("b", 40)}
	if err := store.Put(v); err != nil {
		t.Fatalf("put verdict: %v", err)
	}

	revoke(context.Background(), http.DefaultClient, store, v, "test revocation", webhook.URL, quietLogger())
	if calls != 1 {
		t.Fatalf("webhook calls = %d, want 1", calls)
	}
	if payload["event"] != "rl.verdict.revoked" || payload["sha256"] != v.SHA256 {
		t.Errorf("webhook payload = %v, want revocation event for %s", payload, v.SHA256)
	}
	stored, err := store.Get(v.SHA256)
	if err != nil {
		t.Fatalf("get revoked verdict: %v", err)
	}
	if !stored.Revoked {
		t.Errorf("stored verdict Revoked = false, want true")
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
