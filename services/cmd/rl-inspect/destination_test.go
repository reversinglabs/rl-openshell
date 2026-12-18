package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
)

type destinationClientFunc func(context.Context, []string) ([]rlclient.NetworkReputation, error)

func (f destinationClientFunc) NetworkReputationQuery(ctx context.Context, locations []string) ([]rlclient.NetworkReputation, error) {
	return f(ctx, locations)
}

func TestDestinationConfig(t *testing.T) {
	defaultConfig, err := ParseConfig(nil)
	if err != nil || defaultConfig.InspectDestination {
		t.Fatalf("default opt-in = %+v, %v", defaultConfig, err)
	}
	if _, err := ParseConfig(cfg(t, map[string]any{"inspect_destination": "true"})); err == nil {
		t.Fatal("non-boolean opt-in accepted")
	}
}

func TestDestinationClientRejectsRedirectsAndInvalidEndpoints(t *testing.T) {
	forwarded := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded++; t.Error("redirect target received request") }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/capture")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	environment := map[string]string{"RL_TICLOUD_USER": "test-user", "RL_TICLOUD_PASSWORD": "test-password", "RL_TICLOUD_URL": source.URL, "RL_ALLOW_INSECURE_TRANSPORT": "true"}
	client, err := destinationIntelligence(func(key string) string { return environment[key] })
	if err != nil {
		t.Fatal(err)
	}
	o := (&engine{destination: client}).evaluateDestination(context.Background(), &Config{InspectDestination: true}, &mw.HttpRequestTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/"})
	if !o.deny || o.reasonCode != rcDestinationUnavailable || forwarded != 0 {
		t.Fatalf("redirect outcome=%+v forwarded=%d", o, forwarded)
	}
	for _, endpoint := range []string{"http://user:password@example.com", "https://example.com/?secret=never-send", "https://example.com/#fragment", "ftp://example.com", "https:///missing"} {
		environment["RL_TICLOUD_URL"] = endpoint
		if _, err := destinationIntelligence(func(key string) string { return environment[key] }); err == nil {
			t.Errorf("accepted invalid endpoint %q", endpoint)
		}
	}
}

func TestDestinationQueries(t *testing.T) {
	for _, tt := range []struct {
		name, host, path string
		port             uint32
		want             []string
	}{
		{"domain", "EXAMPLE.COM.", "/safe%20path", 443, []string{"example.com", "https://example.com/safe%20path"}},
		{"ipv4", "192.0.2.1", "/", 8443, []string{"192.0.2.1", "https://192.0.2.1:8443/"}},
		{"ipv6", "2001:db8::1", "/", 443, []string{"2001:db8::1", "https://[2001:db8::1]/"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := &engine{destination: destinationClientFunc(func(ctx context.Context, got []string) ([]rlclient.NetworkReputation, error) {
				if !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("queries=%q want=%q", got, tt.want)
				}
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 300*time.Millisecond {
					t.Fatal("missing total lookup deadline")
				}
				return []rlclient.NetworkReputation{{RequestedNetworkLocation: got[0], Classification: "known"}, {RequestedNetworkLocation: got[1], Classification: "unknown"}}, nil
			})}
			o := e.evaluateDestination(context.Background(), &Config{InspectDestination: true}, &mw.HttpRequestTarget{Scheme: "https", Host: tt.host, Port: tt.port, Path: tt.path, Query: "token=never-send"})
			if o == nil || o.deny || o.metadata["rl_destination_url_classification"] != "unknown" {
				t.Fatalf("outcome=%+v", o)
			}
			for _, value := range o.metadata {
				if strings.Contains(value, "never-send") {
					t.Fatal("query leaked in metadata")
				}
			}
		})
	}
}

func TestDestinationVerdictsAndFailures(t *testing.T) {
	for _, tt := range []struct {
		name, hostClass, urlClass, reason string
		missing, duplicate, clientError   bool
	}{
		{name: "known", hostClass: "known", urlClass: "known"},
		{name: "unknown", hostClass: "unknown", urlClass: "unknown"},
		{name: "malicious", hostClass: "known", urlClass: "malicious", reason: rcDestinationDenied},
		{name: "suspicious", hostClass: "suspicious", urlClass: "known", reason: rcDestinationDenied},
		{name: "partial", hostClass: "known", missing: true, reason: rcDestinationUnavailable},
		{name: "duplicate", hostClass: "known", urlClass: "known", duplicate: true, reason: rcDestinationUnavailable},
		{name: "malformed", hostClass: "known", urlClass: "", reason: rcDestinationUnavailable},
		{name: "error", clientError: true, reason: rcDestinationUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := &engine{destination: destinationClientFunc(func(_ context.Context, keys []string) ([]rlclient.NetworkReputation, error) {
				if tt.clientError {
					return nil, errors.New("secret-url-must-not-appear")
				}
				result := []rlclient.NetworkReputation{{RequestedNetworkLocation: keys[0], Classification: tt.hostClass}}
				if !tt.missing {
					result = append(result, rlclient.NetworkReputation{RequestedNetworkLocation: keys[1], Classification: tt.urlClass})
				}
				if tt.duplicate {
					result = append(result, result[0])
				}
				return result, nil
			})}
			o := e.evaluateDestination(context.Background(), &Config{InspectDestination: true}, &mw.HttpRequestTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/"})
			if o == nil || o.deny != (tt.reason != "") || o.reasonCode != tt.reason {
				t.Fatalf("outcome=%+v", o)
			}
			if strings.Contains(o.reason, "secret") {
				t.Fatal("upstream error leaked")
			}
		})
	}
}

func TestDestinationInvalidAndDisabled(t *testing.T) {
	e := &engine{destination: destinationClientFunc(func(context.Context, []string) ([]rlclient.NetworkReputation, error) {
		t.Fatal("invalid/disabled check queried")
		return nil, nil
	})}
	if got := e.evaluateDestination(context.Background(), &Config{}, nil); got != nil {
		t.Fatal("disabled changed behavior")
	}
	for _, target := range []*mw.HttpRequestTarget{nil, {Scheme: "ftp", Host: "example.com", Port: 21, Path: "/"}, {Scheme: "https", Host: "user@example.com", Port: 443, Path: "/"}, {Scheme: "https", Host: "example.com", Port: 0, Path: "/"}, {Scheme: "https", Host: "example.com", Port: 70000, Path: "/"}, {Scheme: "https", Host: "example.com", Port: 443, Path: "relative"}, {Scheme: "https", Host: "example.com", Port: 443, Path: "/a?token=secret"}, {Scheme: "https", Host: "example.com:443", Port: 443, Path: "/"}} {
		if got := e.evaluateDestination(context.Background(), &Config{InspectDestination: true}, target); got == nil || !got.deny || got.reasonCode != rcDestinationUnavailable {
			t.Fatalf("invalid target accepted: %+v", target)
		}
	}
}

func TestDestinationTimeoutAndAllowedMetadata(t *testing.T) {
	var log bytes.Buffer
	insight := fakeInsight(t, "")
	defer insight.Close()
	s := newTestServerWithLog(t, insight.URL, &log)
	calls := 0
	s.eng.destination = destinationClientFunc(func(ctx context.Context, keys []string) ([]rlclient.NetworkReputation, error) {
		calls++
		return []rlclient.NetworkReputation{{RequestedNetworkLocation: keys[0], Classification: "known"}, {RequestedNetworkLocation: keys[1], Classification: "unknown"}}, nil
	})
	result, err := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, Config: cfg(t, map[string]any{"inspect_destination": true}), Target: &mw.HttpRequestTarget{Scheme: "https", Host: "example.com", Port: 443, Method: "GET", Path: "/", Query: "secret=not-logged"}})
	if err != nil || calls != 1 || result.GetDecision() != mw.Decision_DECISION_ALLOW || result.GetMetadata()["rl_destination_url_classification"] != "unknown" {
		t.Fatalf("result=%+v calls=%d err=%v", result, calls, err)
	}
	if strings.Contains(log.String(), "not-logged") {
		t.Fatal("query logged")
	}
	result, err = s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
		Config: cfg(t, map[string]any{"inspect_destination": true}), Body: []byte("ordinary text"),
		Target: &mw.HttpRequestTarget{Scheme: "https", Host: "example.com", Port: 443, Method: "POST", Path: "/"}})
	if err != nil || result.GetDecision() != mw.Decision_DECISION_ALLOW || result.GetMetadata()["rl_destination_url_classification"] != "unknown" || result.GetMetadata()["rl_sha256"] == "" {
		t.Fatalf("body path lost classification: %+v %v", result, err)
	}
	s.eng.destination = destinationClientFunc(func(ctx context.Context, _ []string) ([]rlclient.NetworkReputation, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	start := time.Now()
	o := s.eng.evaluateDestination(context.Background(), &Config{InspectDestination: true}, &mw.HttpRequestTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/"})
	if !o.deny || o.reasonCode != rcDestinationUnavailable || time.Since(start) > time.Second {
		t.Fatalf("timeout outcome=%+v elapsed=%s", o, time.Since(start))
	}
}

func TestDestinationUsesPrivateQueryAndObserve(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			RL struct {
				Query struct {
					Private   bool `json:"private"`
					Locations []struct {
						Location string `json:"network_location"`
					} `json:"network_locations"`
				} `json:"query"`
			} `json:"rl"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		if !payload.RL.Query.Private || len(payload.RL.Query.Locations) != 2 {
			t.Error("not one private batched query")
		}
		entries := []rlclient.NetworkReputation{}
		for _, location := range payload.RL.Query.Locations {
			if strings.ContainsAny(location.Location, "?#") {
				t.Error("query or fragment sent")
			}
			entries = append(entries, rlclient.NetworkReputation{RequestedNetworkLocation: location.Location, Classification: "malicious"})
		}
		json.NewEncoder(w).Encode(map[string]any{"rl": map[string]any{"entries": entries}})
	}))
	defer api.Close()
	s := newTestServer(t, "http://unused")
	client := rlclient.NewIntelligence("test", "test", true)
	client.BaseURL = api.URL
	s.eng.destination = client
	result, err := s.EvaluateHttpRequest(context.Background(), &mw.HttpRequestEvaluation{Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
		Config: cfg(t, map[string]any{"inspect_destination": true, "mode": "observe"}), Target: &mw.HttpRequestTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/", Query: "token=never-send"}})
	if err != nil || result.GetDecision() != mw.Decision_DECISION_ALLOW || result.GetMetadata()["rl_would_deny"] != rcDestinationDenied {
		t.Fatalf("observe handling=%+v %v", result, err)
	}
}
