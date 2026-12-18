package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"github.com/reversinglabs/rl-openshell/internal/filetype"
)

type fakeRespStream struct {
	grpc.ServerStream
	ctx     context.Context
	events  []*mw.HttpResponseEvent
	results []*mw.HttpResponseEventResult
}

func (s *fakeRespStream) Recv() (*mw.HttpResponseEvent, error) {
	if len(s.events) == 0 {
		return nil, io.EOF
	}
	ev := s.events[0]
	s.events = s.events[1:]
	return ev, nil
}

func (s *fakeRespStream) Send(result *mw.HttpResponseEventResult) error {
	s.results = append(s.results, result)
	return nil
}

func (s *fakeRespStream) Context() context.Context { return s.ctx }

func runResponse(t *testing.T, srv *server, events ...*mw.HttpResponseEvent) []*mw.HttpResponseEventResult {
	t.Helper()
	if srv.eng == nil {
		srv = newTestServer(t, "http://127.0.0.1:0")
	}
	stream := &fakeRespStream{ctx: context.Background(), events: events}
	if err := srv.Evaluate(stream); err != nil {
		t.Fatal(err)
	}
	return stream.results
}

func TestResponseLogHasHashAndSandbox(t *testing.T) {
	var buf bytes.Buffer
	srv := newTestServerWithLog(t, "http://127.0.0.1:0", &buf)
	body := append([]byte("MZ"), make([]byte, 200)...)
	pf := responsePreflight(cfg(t, nil), 200)
	pf.GetPreflight().Context = &mw.RequestContext{RequestId: "r1", SandboxId: "sb1"}
	results := runResponse(t, srv, pf, responseBody(body))
	_, want := hashes(body)
	if results[1].GetBodyResult().GetReasonCode() != rcTypeDenied {
		t.Fatalf("want type denial, got %+v", results[1])
	}
	log := evidenceLog(t, &buf, "http_response")
	if log["rl_sha256"] != want || log["sandbox_id"] != "sb1" || log["request_id"] != "r1" {
		t.Fatalf("incomplete response evidence: %+v", log)
	}
}

func TestPreflightDecisionLogged(t *testing.T) {
	for _, tc := range []struct {
		name           string
		config         map[string]any
		status         uint32
		uninspectable  bool
		oversize       bool
		action, reason string
	}{
		{name: "disabled", config: map[string]any{"inspect_responses": false}, status: 200, action: "skip"},
		{name: "non2xx", status: 404, action: "skip"},
		{name: "uninspectable_skip", config: map[string]any{"skip_uninspectable": true}, status: 200, uninspectable: true, action: "skip"},
		{name: "uninspectable_block", status: 200, uninspectable: true, action: "block_delivery", reason: rcUninspectable},
		{name: "oversize_block", status: 200, uninspectable: true, oversize: true, action: "block_delivery", reason: rcOversize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			srv := newTestServerWithLog(t, "http://127.0.0.1:0", &buf)
			pf := responsePreflight(cfg(t, tc.config), tc.status)
			pf.GetPreflight().Context = &mw.RequestContext{RequestId: "r1", SandboxId: "sb1"}
			if tc.uninspectable {
				pf.GetPreflight().PermittedBodyModes = nil
			}
			if tc.oversize {
				pf.GetPreflight().Headers = []*mw.HttpHeader{{Name: "content-length", Value: "2048"}}
			}
			runResponse(t, srv, pf)
			log := evidenceLog(t, &buf, "http_response_preflight")
			if log["request_id"] != "r1" || log["sandbox_id"] != "sb1" || log["action"] != tc.action || log["reason"] != tc.reason {
				t.Fatalf("incomplete preflight evidence: %+v", log)
			}
			if _, exists := log["rl_sha256"]; exists {
				t.Fatal("preflight must not invent a body hash")
			}
			if got := bytes.Count(buf.Bytes(), []byte(`"msg":"http_response_preflight"`)); got != 1 {
				t.Fatalf("want one preflight log, got %d", got)
			}
		})
	}
}

func responsePreflight(config *structpb.Struct, statusCode uint32, headers ...*mw.HttpHeader) *mw.HttpResponseEvent {
	return &mw.HttpResponseEvent{Event: &mw.HttpResponseEvent_Preflight{Preflight: &mw.HttpResponsePreflight{
		Config: config, StatusCode: statusCode, Headers: headers,
		PermittedBodyModes: []mw.HttpResponseBodyMode{mw.HttpResponseBodyMode_HTTP_RESPONSE_BODY_MODE_WHOLE_BODY_BYTES},
		MaxPayloadBytes:    1024,
	}}}
}

func responseBody(data []byte) *mw.HttpResponseEvent {
	return &mw.HttpResponseEvent{Event: &mw.HttpResponseEvent_Body{Body: &mw.HttpResponseBodyUnit{Sequence: 1, EndOfStream: true, Payload: &mw.HttpResponseBodyUnit_Data{Data: data}}}}
}

func pilotResponseConfig(t *testing.T, overrides map[string]any) *structpb.Struct {
	t.Helper()
	m := map[string]any{"mode": "enforce", "path": "deep", "on_lookup_error": "hold", "inspect_responses": true, "skip_uninspectable": false, "allow_unknown": false, "deny_suspicious": true, "deny_types": []any{"executable", "script"}}
	for k, v := range overrides {
		m[k] = v
	}
	return cfg(t, m)
}

type pilotInsightFixture struct {
	mu           sync.Mutex
	lookup, scan int
	bodies       [][]byte
	status       int
	response     string
}

func (f *pilotInsightFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/check-sample/hash/sha1/"):
		f.lookup++
		_, _ = io.WriteString(w, `{"classification":"OK"}`)
	case r.URL.Path == "/scan":
		f.scan++
		b, _ := io.ReadAll(r.Body)
		f.bodies = append(f.bodies, b)
		if f.status != 0 {
			w.WriteHeader(f.status)
		}
		_, _ = io.WriteString(w, f.response)
	default:
		http.NotFound(w, r)
	}
}

func TestResponsePilotLimits(t *testing.T) {
	for _, tc := range []struct {
		name            string
		cap             uint64
		size            int
		header          string
		overrides       map[string]any
		preblock, block bool
		reason          string
		lookup, scan    int
	}{
		{name: "zero_cap", cap: 0, size: 9, preblock: true, reason: rcUninspectable},
		{name: "over_peer_cap_absent_length", cap: 8, size: 9, block: true, reason: rcOversize},
		{name: "over_peer_cap_false_length", cap: 8, size: 9, header: "1", block: true, reason: rcOversize},
		{name: "over_local_cap", cap: maxPayload + 1024, size: maxPayload + 1, block: true, reason: rcOversize},
		{name: "at_peer_cap", cap: 8, size: 8, lookup: 1, scan: 1},
		{name: "at_local_cap", cap: maxPayload, size: maxPayload, lookup: 1, scan: 1},
		{name: "fast_unchanged", cap: 8, size: 9, overrides: map[string]any{"path": "fast"}, block: true, reason: rcUnknownHold, lookup: 1},
		{name: "observe_unchanged", cap: 8, size: 9, overrides: map[string]any{"mode": "observe"}, lookup: 1, scan: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &pilotInsightFixture{response: `{"classification":"OK","file_type":"Text/Plain","errors":[],"analysis_information":{"partial_unpacking":false}}`}
			h := httptest.NewServer(http.HandlerFunc(f.serve))
			defer h.Close()
			srv := newTestServer(t, h.URL)
			pf := responsePreflight(pilotResponseConfig(t, tc.overrides), 200)
			pf.GetPreflight().MaxPayloadBytes = tc.cap
			pf.GetPreflight().Context = &mw.RequestContext{RequestId: "pilot-r1", SandboxId: "pilot-s1"}
			if tc.header != "" {
				pf.GetPreflight().Headers = []*mw.HttpHeader{{Name: "content-length", Value: tc.header}}
			}
			body := bytes.Repeat([]byte("x"), tc.size)
			if string(filetype.Identify(body)) != "text" {
				t.Fatalf("fixture kind: %s", filetype.Identify(body))
			}
			events := []*mw.HttpResponseEvent{pf}
			if !tc.preblock {
				events = append(events, responseBody(body))
			}
			r := runResponse(t, srv, events...)
			pre := r[0].GetPreflightResult()
			if tc.preblock {
				if pre.GetBlockDelivery() == nil || pre.GetReasonCode() != tc.reason {
					t.Errorf("preflight: %v", pre)
				}
			} else {
				if pre.GetInspect() == nil {
					t.Fatalf("preflight: %v", pre)
				}
				b := r[1].GetBodyResult()
				if tc.block {
					if b.GetBlockDelivery() == nil || b.GetReasonCode() != tc.reason {
						t.Errorf("body: %v", b)
					}
				} else if b.GetPassThrough() == nil {
					t.Errorf("body: %v", b)
				}
				if tc.scan == 1 && (len(f.bodies) != 1 || !bytes.Equal(f.bodies[0], body) || b.GetMetadata()["rl_sha256"] != fmt.Sprintf("%x", sha256.Sum256(body))) {
					t.Errorf("scan body/hash mismatch")
				}
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.lookup != tc.lookup || f.scan != tc.scan {
				t.Errorf("lookup/scan=%d/%d want %d/%d", f.lookup, f.scan, tc.lookup, tc.scan)
			}
		})
	}
}

func TestResponsePilotEvidence(t *testing.T) {
	clean := `{"classification":"OK","file_type":"Text/Plain","errors":[],"analysis_information":{"partial_unpacking":false}}`
	for _, tc := range []struct {
		name, response, reason string
		status                 int
	}{
		{"clean", clean, "", 0},
		{"malicious", `{"classification":"malicious"}`, rcMalicious, 0},
		{"suspicious", `{"classification":"suspicious"}`, rcSuspicious, 0},
		{"malformed", `{`, rcUnknownHold, 0},
		{"empty_object", `{}`, rcUnknownHold, 0},
		{"unknown", `{"classification":"unknown"}`, rcUnknownHold, 0},
		{"analysis_errors", `{"classification":"OK","file_type":"Text/Plain","errors":["synthetic incomplete analysis"],"analysis_information":{"partial_unpacking":false}}`, rcUnknownHold, 0},
		{"partial_unpacking", `{"classification":"OK","file_type":"Text/Plain","errors":[],"analysis_information":{"partial_unpacking":true}}`, rcUnknownHold, 0},
		{"busy", clean, rcUnknownHold, 429}, {"timeout_status", clean, rcUnknownHold, 524}, {"server_error", clean, rcUnknownHold, 500}, {"upload_too_large", clean, rcOversize, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte("pilot-complete-body\n")
			if string(filetype.Identify(body)) != "text" {
				t.Fatalf("fixture kind: %s", filetype.Identify(body))
			}
			f := &pilotInsightFixture{response: tc.response, status: tc.status}
			h := httptest.NewServer(http.HandlerFunc(f.serve))
			defer h.Close()
			var logBuffer bytes.Buffer
			srv := newTestServerWithLog(t, h.URL, &logBuffer)
			runs := 1
			if tc.name == "clean" || tc.name == "malformed" || tc.name == "empty_object" || tc.name == "unknown" || tc.name == "analysis_errors" || tc.name == "partial_unpacking" {
				runs = 2
			}
			for i := 0; i < runs; i++ {
				logBuffer.Reset()
				pf := responsePreflight(pilotResponseConfig(t, nil), 200)
				pf.GetPreflight().Context = &mw.RequestContext{RequestId: fmt.Sprintf("pilot-r%d", i+1), SandboxId: "pilot-s1"}
				r := runResponse(t, srv, pf, responseBody(body))
				if r[0].GetPreflightResult().GetInspect() == nil {
					t.Fatal("preflight did not inspect")
				}
				b := r[1].GetBodyResult()
				if tc.reason == "" {
					if b.GetPassThrough() == nil || b.GetMetadata()["rl_analysis_method"] != "fie_scan" || b.GetMetadata()["rl_classification"] != "known" {
						t.Errorf("body: %v", b)
					}
				} else if b.GetBlockDelivery() == nil || b.GetReasonCode() != tc.reason {
					t.Errorf("body: %v", b)
				}
				if b.GetMetadata()["rl_sha256"] != fmt.Sprintf("%x", sha256.Sum256(body)) {
					t.Error("body digest mismatch")
				}
				log := evidenceLog(t, &logBuffer, "http_response")
				if log["body_bytes"] != float64(len(body)) || log["body_complete"] != true || log["rl_sha256"] != b.GetMetadata()["rl_sha256"] {
					t.Fatalf("incomplete full-body evidence: %+v", log)
				}
				if tc.reason == "" && (log["rl_analysis_method"] != "fie_scan" || log["rl_scan_classification"] != "ok") {
					t.Fatalf("missing successful scan evidence: %+v", log)
				}
				if tc.reason != "" && log["rl_analysis_method"] == "fie_scan" {
					t.Fatalf("failed scan claimed success: %+v", log)
				}
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.lookup != runs || f.scan != runs || len(f.bodies) != runs {
				t.Fatalf("lookup/scan/bodies=%d/%d/%d", f.lookup, f.scan, len(f.bodies))
			}
			for _, got := range f.bodies {
				if !bytes.Equal(got, body) || sha256.Sum256(got) != sha256.Sum256(body) {
					t.Error("captured body mismatch")
				}
				changed := append([]byte(nil), got...)
				changed[0] ^= 1
				if bytes.Equal(changed, body) || sha256.Sum256(changed) == sha256.Sum256(body) {
					t.Error("changed body must fail byte and digest binding")
				}
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		f := &pilotInsightFixture{response: clean}
		h := httptest.NewServer(http.HandlerFunc(f.serve))
		defer h.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		stream := &fakeRespStream{ctx: ctx, events: []*mw.HttpResponseEvent{responsePreflight(pilotResponseConfig(t, nil), 200), responseBody([]byte("pilot-complete-body\n"))}}
		if err := newTestServer(t, h.URL).Evaluate(stream); err != nil {
			t.Fatal(err)
		}
		b := stream.results[1].GetBodyResult()
		if b.GetBlockDelivery() == nil || b.GetReasonCode() != rcUnknownHold {
			t.Fatalf("body: %v", b)
		}
	})
}

func TestResponsePilotExclusions(t *testing.T) {
	for _, name := range []string{"empty", "non_2xx", "disabled", "no_whole_body", "non_final", "wrong_sequence"} {
		t.Run(name, func(t *testing.T) {
			f := &pilotInsightFixture{response: `{"classification":"OK"}`}
			h := httptest.NewServer(http.HandlerFunc(f.serve))
			defer h.Close()
			overrides := map[string]any{}
			if name == "disabled" {
				overrides["inspect_responses"] = false
			}
			pf := responsePreflight(pilotResponseConfig(t, overrides), 200)
			pf.GetPreflight().Context = &mw.RequestContext{RequestId: "pilot-r1", SandboxId: "pilot-s1"}
			if name == "non_2xx" {
				pf.GetPreflight().StatusCode = 404
			}
			if name == "no_whole_body" {
				pf.GetPreflight().PermittedBodyModes = nil
			}
			events := []*mw.HttpResponseEvent{pf}
			if name == "empty" || name == "non_final" || name == "wrong_sequence" {
				body := responseBody(nil)
				if name == "non_final" {
					body.GetBody().EndOfStream = false
				}
				if name == "wrong_sequence" {
					body.GetBody().Sequence = 2
				}
				events = append(events, body)
			}
			stream := &fakeRespStream{ctx: context.Background(), events: events}
			err := newTestServer(t, h.URL).Evaluate(stream)
			if name == "non_final" || name == "wrong_sequence" {
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("error: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if name == "empty" {
				if stream.results[1].GetBodyResult().GetPassThrough() == nil || stream.results[1].GetBodyResult().GetMetadata()["rl_sha256"] != "" {
					t.Fatal("empty did not pass")
				}
			} else if name == "no_whole_body" {
				p := stream.results[0].GetPreflightResult()
				if p.GetBlockDelivery() == nil || p.GetReasonCode() != rcUninspectable {
					t.Fatalf("preflight: %v", p)
				}
			} else if stream.results[0].GetPreflightResult().GetSkip() == nil {
				t.Fatal("preflight did not skip")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.lookup != 0 || f.scan != 0 {
				t.Fatalf("lookup/scan=%d/%d", f.lookup, f.scan)
			}
		})
	}
}

func TestResponseSkipsNon2xx(t *testing.T) {
	results := runResponse(t, &server{}, responsePreflight(cfg(t, nil), 404))
	if len(results) != 1 || results[0].GetPreflightResult().GetSkip() == nil {
		t.Fatalf("want one skip result, got %+v", results)
	}
}

func TestResponseSkipsWhenInspectDisabled(t *testing.T) {
	config := cfg(t, map[string]any{"inspect_responses": false})
	results := runResponse(t, &server{}, responsePreflight(config, 200))
	if len(results) != 1 || results[0].GetPreflightResult().GetSkip() == nil {
		t.Fatalf("want one skip result, got %+v", results)
	}
}

func TestResponseBlocksUninspectableEnforce(t *testing.T) {
	preflight := responsePreflight(cfg(t, nil), 200)
	preflight.GetPreflight().PermittedBodyModes = nil
	results := runResponse(t, &server{}, preflight)
	got := results[0].GetPreflightResult()
	if got.GetBlockDelivery() == nil || got.GetReasonCode() != rcUninspectable {
		t.Fatalf("want uninspectable block, got %+v", got)
	}
}

func TestResponseOversizeReason(t *testing.T) {
	preflight := responsePreflight(cfg(t, nil), 200)
	preflight.GetPreflight().PermittedBodyModes = nil
	preflight.GetPreflight().MaxPayloadBytes = 10
	preflight.GetPreflight().Headers = []*mw.HttpHeader{{Name: "content-length", Value: "2048"}}
	results := runResponse(t, &server{}, preflight)
	got := results[0].GetPreflightResult()
	if got.GetBlockDelivery() == nil || got.GetReasonCode() != rcOversize {
		t.Fatalf("want oversize block, got %+v", got)
	}
}

func TestResponseObserveSkipsUninspectable(t *testing.T) {
	config := cfg(t, map[string]any{"mode": "observe", "skip_uninspectable": true})
	preflight := responsePreflight(config, 200)
	preflight.GetPreflight().PermittedBodyModes = nil
	results := runResponse(t, &server{}, preflight)
	if len(results) != 1 || results[0].GetPreflightResult().GetSkip() == nil {
		t.Fatalf("want one skip result, got %+v", results)
	}
}

func TestResponseInspectPassThrough(t *testing.T) {
	fie := fakeInsight(t, "")
	defer fie.Close()
	srv := newTestServer(t, fie.URL)
	results := runResponse(t, srv, responsePreflight(cfg(t, nil), 200), responseBody([]byte("plain response")))
	if len(results) != 2 || results[0].GetPreflightResult().GetInspect() == nil || results[1].GetBodyResult().GetPassThrough() == nil {
		t.Fatalf("want inspect then pass-through, got %+v", results)
	}
}

func TestResponseInspectDeniesMalicious(t *testing.T) {
	body := []byte("malicious response body")
	hash, _ := hashes(body)
	fie := fakeInsight(t, hash)
	defer fie.Close()
	srv := newTestServer(t, fie.URL)
	results := runResponse(t, srv, responsePreflight(cfg(t, nil), 200), responseBody(body))
	got := results[1].GetBodyResult()
	if got.GetBlockDelivery() == nil || got.GetReasonCode() != rcMalicious {
		t.Fatalf("want malicious body block, got %+v", got)
	}
}

func TestResponseBodyBeforePreflightFails(t *testing.T) {
	stream := &fakeRespStream{ctx: context.Background(), events: []*mw.HttpResponseEvent{responseBody([]byte("body"))}}
	err := (&server{}).Evaluate(stream)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition, got %v", err)
	}
}

func TestResponseRejectsMultiUnit(t *testing.T) {
	first := responsePreflight(cfg(t, nil), 200)
	second := responseBody([]byte("body"))
	second.GetBody().EndOfStream = false
	stream := &fakeRespStream{ctx: context.Background(), events: []*mw.HttpResponseEvent{first, second}}
	err := (&server{}).Evaluate(stream)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition, got %v", err)
	}
}
