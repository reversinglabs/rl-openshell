// rl-inspect is the ReversingLabs supervisor middleware for NVIDIA OpenShell.
//
// It implements both gRPC services OpenShell expects on one listener:
//
//	openshell.middleware.v1.SupervisorMiddleware   (Describe, ValidateConfig, EvaluateHttpRequest)
//	openshell.middleware.v1.HttpResponsePreReturn  (Evaluate: preflight -> whole body -> trailers)
//
// One binary serves both registrations; the registration name decides the
// budget (rl-inspect-fast at 500 ms, rl-inspect-deep at 2-5 s) and the policy
// entry's config decides fast vs deep behaviour.
//
// Flags are read from environment variables so the same image runs under
// Helm, Docker and systemd without a config file.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	neturl "net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"github.com/reversinglabs/rl-openshell/internal/extauth"
	"github.com/reversinglabs/rl-openshell/internal/extproto"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

const (
	implName = "reversinglabs/rl-inspect"
	version  = "0.1.0"
	// Platform ceiling (crates/openshell-supervisor-middleware/src/lib.rs).
	maxPayload = 4 << 20
	// gRPC servers reject >4 MiB messages by default; OpenShell docs ask for >= 4.5 MiB.
	grpcMaxMsg = 4608 << 10
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func insightConfig(getenv func(string) string) (url string, deep time.Duration, err error) {
	url = getenv("RL_INSIGHT_URL")
	if url == "" {
		url = "http://insight:8000"
	}
	parsed, parseErr := neturl.Parse(url)
	allowHTTP := getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true"
	if parseErr != nil || parsed.Hostname() == "" || (parsed.Scheme != "https" && !(allowHTTP && parsed.Scheme == "http")) {
		return "", 0, fmt.Errorf("RL_INSIGHT_URL must use https with a host; set RL_ALLOW_INSECURE_TRANSPORT=true to allow http")
	}
	deepSec := 4
	if value := getenv("RL_DEEP_TIMEOUT_S"); value != "" {
		deepSec, _ = strconv.Atoi(value)
	}
	return url, time.Duration(deepSec) * time.Second, nil
}

type server struct {
	mw.UnimplementedSupervisorMiddlewareServer
	mw.UnimplementedHttpResponsePreReturnServer
	eng         *engine
	audience    string
	deepTimeout time.Duration
}

// Describe advertises the bindings. One binding per (operation, phase); a
// request_timeout here may only shorten the operator's registration timeout.
func (s *server) Describe(_ context.Context, req *mw.MiddlewareDescribeRequest) (*mw.MiddlewareManifest, error) {
	if err := extproto.ValidateGateway(req.GetGateway(), extproto.MiddlewareContract); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "gateway protocol mismatch: %v", err)
	}
	return &mw.MiddlewareManifest{
		Name:             implName,
		ServiceVersion:   version,
		ExpectedAudience: s.audience,
		Extension:        extproto.Metadata(extproto.MiddlewareContract, implName, version),
		Bindings: []*mw.MiddlewareBinding{
			{Operation: mw.SupervisorMiddlewareOperation_SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
				Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS, MaxPayloadBytes: maxPayload},
			{Operation: mw.SupervisorMiddlewareOperation_SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_RESPONSE,
				Phase: mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_RETURN, MaxPayloadBytes: maxPayload,
				RequestTimeout: durationpb.New(s.deepTimeout)},
		},
	}, nil
}

func (s *server) ValidateConfig(_ context.Context, req *mw.ValidateConfigRequest) (*mw.ValidateConfigResponse, error) {
	if _, err := ParseConfig(req.GetConfig()); err != nil {
		return &mw.ValidateConfigResponse{Valid: false, Reason: err.Error()}, nil
	}
	return &mw.ValidateConfigResponse{Valid: true}, nil
}

func (s *server) EvaluateHttpRequest(ctx context.Context, req *mw.HttpRequestEvaluation) (*mw.HttpRequestResult, error) {
	if req.GetPhase() != mw.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS {
		return nil, status.Error(codes.InvalidArgument, "rl-inspect binds HTTP_REQUEST at PRE_CREDENTIALS only")
	}
	cfg, err := ParseConfig(req.GetConfig())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "config: %v", err)
	}
	if claims, ok := extauth.FromContext(ctx); ok && claims.CallerKind == "supervisor" &&
		claims.SandboxID != req.GetContext().GetSandboxId() {
		return nil, status.Error(codes.PermissionDenied, "token sandbox_id does not match request context")
	}
	destination := s.eng.evaluateDestination(ctx, cfg, req.GetTarget())
	var o *outcome
	if destination != nil && destination.deny {
		o = s.eng.finish(cfg, destination)
	} else {
		o = s.eng.evaluate(ctx, cfg, req.GetBody(), req.GetContext().GetRequestId())
		if destination != nil {
			for key, value := range destination.metadata {
				o.metadata[key] = value
			}
			o.findings = append(o.findings, destination.findings...)
		}
	}
	s.eng.log.Info("http_request", "sandbox_id", req.GetContext().GetSandboxId(), "request_id", req.GetContext().GetRequestId(),
		"host", req.GetTarget().GetHost(), "method", req.GetTarget().GetMethod(), "deny", o.deny, "reason_code", o.reasonCode,
		"kind", o.metadata["rl_file_kind"], "rl_sha256", o.metadata["rl_sha256"],
		"rl_destination_query_kinds", o.metadata["rl_destination_query_kinds"],
		"rl_destination_query_present", o.metadata["rl_destination_query_present"],
		"rl_destination_lookup_ms", o.metadata["rl_destination_lookup_ms"],
		"rl_destination_domain_classification", o.metadata["rl_destination_domain_classification"],
		"rl_destination_ip_classification", o.metadata["rl_destination_ip_classification"],
		"rl_destination_url_classification", o.metadata["rl_destination_url_classification"])
	res := &mw.HttpRequestResult{Decision: mw.Decision_DECISION_ALLOW, Findings: o.findings, Metadata: o.metadata}
	if o.deny {
		res.Decision, res.ReasonCode, res.Reason = mw.Decision_DECISION_DENY, o.reasonCode, o.reason
	}
	return res, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	listen := env("RL_LISTEN", ":50051")
	insightURL, deepTimeout, err := insightConfig(os.Getenv)
	if err != nil {
		log.Error("Insight transport configuration", "err", err)
		os.Exit(1)
	}
	if os.Getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true" {
		log.Warn("RL_ALLOW_INSECURE_TRANSPORT=true: allowing Insight HTTP and HTTPS-to-HTTP redirects (isolated lab only)")
	}
	storePath := env("RL_VERDICT_STORE", "/var/lib/rl-openshell/verdicts.json")
	registration := env("RL_REGISTRATION_NAME", "rl-inspect-fast")
	audience := env("RL_AUDIENCE", "urn:openshell:extension:middleware:"+registration)
	fastMs, _ := strconv.Atoi(env("RL_FAST_LOOKUP_MS", "300"))
	tlsCert, tlsKey := os.Getenv("RL_TLS_CERT"), os.Getenv("RL_TLS_KEY")
	v, err := extauth.ServerVerifier(audience, os.Getenv)
	if err != nil {
		log.Error("extension authentication configuration", "err", err)
		os.Exit(1)
	}

	store, err := verdict.OpenFile(storePath)
	if err != nil {
		log.Error("open verdict store", "err", err)
		os.Exit(1)
	}
	eng := &engine{insight: rlclient.NewInsight(insightURL, deepTimeout, os.Getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true"),
		store: store, fastTimeout: time.Duration(fastMs) * time.Millisecond, log: log}
	destination, err := destinationIntelligence(os.Getenv)
	if err != nil {
		log.Error("destination transport configuration", "err", err)
		os.Exit(1)
	}
	if destination != nil {
		eng.destination = destination
	}

	var unary grpc.UnaryServerInterceptor
	var stream grpc.StreamServerInterceptor
	if v != nil {
		unary, stream = v.UnaryInterceptor(), v.StreamInterceptor()
	} else {
		log.Warn("RL_ALLOW_INSECURE_DEV_AUTH=true: running WITHOUT extension token verification (isolated lab only)")
		unary, stream = extauth.Insecure()
	}
	opts := []grpc.ServerOption{grpc.MaxRecvMsgSize(grpcMaxMsg), grpc.MaxSendMsgSize(grpcMaxMsg),
		grpc.UnaryInterceptor(unary), grpc.StreamInterceptor(stream)}
	if tlsCert != "" {
		creds, err := credentials.NewServerTLSFromFile(tlsCert, tlsKey)
		if err != nil {
			log.Error("tls", "err", err)
			os.Exit(1)
		}
		opts = append(opts, grpc.Creds(creds))
	}
	gs := grpc.NewServer(opts...)
	srv := &server{eng: eng, audience: audience, deepTimeout: deepTimeout}
	mw.RegisterSupervisorMiddlewareServer(gs, srv)
	mw.RegisterHttpResponsePreReturnServer(gs, srv)
	hs := health.NewServer()
	healthpb.RegisterHealthServer(gs, hs)
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
	log.Info("rl-inspect listening", "addr", listen, "registration", registration, "audience", audience,
		"insight", insightURL, "tls", tlsCert != "", "jwt", v != nil)
	if err := gs.Serve(ln); err != nil {
		fmt.Fprintln(os.Stderr, strings.TrimSpace(err.Error()))
		os.Exit(1)
	}
}
