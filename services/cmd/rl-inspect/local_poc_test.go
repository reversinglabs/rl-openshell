package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// TestLocalInspectGRPCPOC exercises a real middleware RPC through the engine and
// Insight HTTP client. The product verdict is synthetic; gateway integration,
// process startup, extension authentication, and deployment are outside this test.
func TestLocalInspectGRPCPOC(t *testing.T) {
	body := []byte("harmless local middleware POC; synthetic malicious verdict\n")
	sha1, _ := hashes(body)
	unavailableBody := []byte("harmless distinct fixture for synthetic Insight outage\n")
	unavailableSHA1, _ := hashes(unavailableBody)
	var lookups atomic.Int32
	insight := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || (r.URL.Path != "/check-sample/hash/sha1/"+sha1 && r.URL.Path != "/check-sample/hash/sha1/"+unavailableSHA1) {
			t.Errorf("unexpected Insight request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		lookups.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/check-sample/hash/sha1/"+unavailableSHA1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"error":"synthetic outage"}`)
			return
		}
		io.WriteString(w, `{"classification":"malicious"}`)
	}))
	t.Cleanup(insight.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Test server listens only on loopback and carries synthetic data.
	server := grpc.NewServer() // nosemgrep: go.grpc.security.grpc-server-insecure-connection.grpc-server-insecure-connection
	mw.RegisterSupervisorMiddlewareServer(server, newTestServer(t, insight.URL))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-served; err != nil {
			t.Errorf("middleware gRPC server: %v", err)
		}
	})
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	client := mw.NewSupervisorMiddlewareClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.Log("stage=submit request=local-poc transport=loopback-grpc insight=synthetic-http")
	result, err := client.EvaluateHttpRequest(ctx, &mw.HttpRequestEvaluation{
		Phase:   mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
		Body:    body,
		Context: &mw.RequestContext{RequestId: "local-poc", SandboxId: "synthetic-sandbox"},
	}, grpc.WaitForReady(true))
	if err != nil {
		t.Fatalf("middleware RPC: %v", err)
	}
	if result.Decision != mw.Decision_DECISION_DENY || result.ReasonCode != rcMalicious {
		t.Fatalf("synthetic malicious product verdict must deny: %v", result)
	}
	if got := lookups.Load(); got != 1 {
		t.Fatalf("Insight HTTP lookups: got %d, want 1", got)
	}
	t.Logf("stage=verdict request=local-poc insight_lookups=1 decision=%s reason=%s", result.Decision, result.ReasonCode)

	// Distinct bytes bypass the first verdict's cache and force the outage lookup.
	t.Log("stage=submit request=local-poc-outage policy=on_lookup_error:hold insight=synthetic-503")
	result, err = client.EvaluateHttpRequest(ctx, &mw.HttpRequestEvaluation{
		Phase:   mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
		Body:    unavailableBody,
		Context: &mw.RequestContext{RequestId: "local-poc-outage", SandboxId: "synthetic-sandbox"},
		Config:  cfg(t, map[string]any{"mode": "enforce", "path": "fast", "on_lookup_error": "hold"}),
	})
	if err != nil {
		t.Fatalf("outage middleware RPC: %v", err)
	}
	if result.Decision != mw.Decision_DECISION_DENY || result.Metadata["rl_lookup_error"] != "true" {
		t.Fatalf("unavailable Insight must hold with lookup-error evidence: %v", result)
	}
	if got := lookups.Load(); got != 2 {
		t.Fatalf("Insight HTTP lookups after outage: got %d, want 2", got)
	}
	t.Logf("stage=verdict request=local-poc-outage insight_lookups=2 decision=%s reason=%s lookup_error=true", result.Decision, result.ReasonCode)
}
