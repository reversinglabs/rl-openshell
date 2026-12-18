package main

import (
	"errors"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
)

// Evaluate implements HttpResponsePreReturn: a lockstep stream of
// preflight -> body unit(s) -> trailers -> optional session_end.
//
// Decision at preflight (headers only, before any byte reaches the agent):
//   - inspect_responses=false, non-2xx status, or no body     -> skip
//   - WHOLE_BODY_BYTES not permitted (compressed, partial, no-transform,
//     larger than max_payload_bytes)                           -> block_delivery rl_uninspectable
//     (or skip when skip_uninspectable=true)
//   - otherwise                                                -> inspect WHOLE_BODY_BYTES
//
// Requesting a body mode OpenShell did not permit is a middleware *failure*
// (502 under fail_closed), so the explicit block/skip decision above is what
// keeps uninspectable traffic from turning into failures.
func (s *server) Evaluate(stream grpc.BidiStreamingServer[mw.HttpResponseEvent, mw.HttpResponseEventResult]) error {
	var cfg *Config
	var requestID string
	var sandboxID string
	inspecting := false
	var effectiveCap uint64
	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch e := ev.GetEvent().(type) {
		case *mw.HttpResponseEvent_Preflight:
			pf := e.Preflight
			requestID = pf.GetContext().GetRequestId()
			sandboxID = pf.GetContext().GetSandboxId()
			cfg, err = ParseConfig(pf.GetConfig())
			if err != nil {
				return status.Errorf(codes.InvalidArgument, "config: %v", err)
			}
			res := &mw.HttpResponsePreflightResult{Metadata: map[string]string{"rl_path": cfg.Path, "rl_mode": cfg.Mode}}
			switch {
			case !cfg.InspectResponses, pf.GetStatusCode() < 200, pf.GetStatusCode() >= 300:
				res.Action = &mw.HttpResponsePreflightResult_Skip{Skip: &mw.HttpResponsePreflightSkip{}}
			case !permits(pf.GetPermittedBodyModes(), mw.HttpResponseBodyMode_HTTP_RESPONSE_BODY_MODE_WHOLE_BODY_BYTES):
				if cfg.SkipUninspectable || cfg.Mode == "observe" {
					res.Action = &mw.HttpResponsePreflightResult_Skip{Skip: &mw.HttpResponsePreflightSkip{}}
					res.Findings = []*mw.Finding{{Type: "rl.uninspectable", Label: "response body could not be inspected (encoded, partial, no-transform or oversize)", Count: 1, Confidence: "high", Severity: "low"}}
				} else {
					res.Action = &mw.HttpResponsePreflightResult_BlockDelivery{BlockDelivery: &mw.HttpResponseBlockDelivery{}}
					res.ReasonCode = rcUninspectable
					if contentLength(pf.GetHeaders()) > int64(pf.GetMaxPayloadBytes()) && pf.GetMaxPayloadBytes() > 0 {
						res.ReasonCode = rcOversize
					}
					res.Reason = "destination requires body inspection and this response cannot be inspected"
				}
			case cfg.Mode == "enforce" && cfg.Path == "deep" && pf.GetMaxPayloadBytes() == 0:
				res.Action = &mw.HttpResponsePreflightResult_BlockDelivery{BlockDelivery: &mw.HttpResponseBlockDelivery{}}
				res.ReasonCode = rcUninspectable
				res.Reason = "destination requires body inspection but response cannot be inspected"
			default:
				if cfg.Mode == "enforce" && cfg.Path == "deep" {
					effectiveCap = pf.GetMaxPayloadBytes()
					if effectiveCap > uint64(maxPayload) {
						effectiveCap = uint64(maxPayload)
					}
				}
				inspecting = true
				res.Action = &mw.HttpResponsePreflightResult_Inspect{Inspect: &mw.HttpResponsePreflightInspect{
					BodyMode: mw.HttpResponseBodyMode_HTTP_RESPONSE_BODY_MODE_WHOLE_BODY_BYTES}}
			}
			if res.GetSkip() != nil || res.GetBlockDelivery() != nil {
				action := "skip"
				if res.GetBlockDelivery() != nil {
					action = "block_delivery"
				}
				s.eng.log.Info("http_response_preflight", "request_id", requestID, "sandbox_id", sandboxID,
					"action", action, "reason", res.ReasonCode)
			}
			if err := stream.Send(&mw.HttpResponseEventResult{Result: &mw.HttpResponseEventResult_PreflightResult{PreflightResult: res}}); err != nil {
				return err
			}

		case *mw.HttpResponseEvent_Body:
			if cfg == nil || !inspecting {
				return status.Error(codes.FailedPrecondition, "body unit before an inspect decision")
			}
			unit := e.Body
			if unit.GetSequence() != 1 || !unit.GetEndOfStream() {
				return status.Error(codes.FailedPrecondition, "WHOLE_BODY_BYTES delivers exactly one unit with end_of_stream")
			}
			if cfg.Mode == "enforce" && cfg.Path == "deep" && uint64(len(unit.GetData())) > effectiveCap {
				res := &mw.HttpResponseBodyResult{Sequence: unit.GetSequence(), Action: &mw.HttpResponseBodyResult_BlockDelivery{BlockDelivery: &mw.HttpResponseBlockDelivery{}}, ReasonCode: rcOversize, Reason: "response body exceeds inspection limit"}
				s.eng.log.Info("http_response", "request_id", requestID, "sandbox_id", sandboxID, "deny", true, "reason_code", rcOversize)
				if err := stream.Send(&mw.HttpResponseEventResult{Result: &mw.HttpResponseEventResult_BodyResult{BodyResult: res}}); err != nil {
					return err
				}
				continue
			}
			o := s.eng.evaluate(stream.Context(), cfg, unit.GetData(), requestID)
			res := &mw.HttpResponseBodyResult{Sequence: unit.GetSequence(), Findings: o.findings, Metadata: o.metadata}
			if o.deny {
				res.Action = &mw.HttpResponseBodyResult_BlockDelivery{BlockDelivery: &mw.HttpResponseBlockDelivery{}}
				res.ReasonCode, res.Reason = o.reasonCode, o.reason
			} else {
				res.Action = &mw.HttpResponseBodyResult_PassThrough{PassThrough: &mw.HttpResponseBodyPassThrough{}}
			}
			s.eng.log.Info("http_response", "request_id", requestID, "sandbox_id", sandboxID,
				"deny", o.deny, "reason_code", o.reasonCode, "kind", o.metadata["rl_file_kind"], "rl_sha256", o.metadata["rl_sha256"],
				"body_bytes", len(unit.GetData()), "body_complete", unit.GetEndOfStream(),
				"rl_analysis_method", o.metadata["rl_analysis_method"], "rl_scan_classification", o.metadata["rl_scan_classification"])
			if err := stream.Send(&mw.HttpResponseEventResult{Result: &mw.HttpResponseEventResult_BodyResult{BodyResult: res}}); err != nil {
				return err
			}

		case *mw.HttpResponseEvent_Trailers:
			if err := stream.Send(&mw.HttpResponseEventResult{Result: &mw.HttpResponseEventResult_TrailersResult{
				TrailersResult: &mw.HttpResponseTrailersResult{}}}); err != nil {
				return err
			}

		case *mw.HttpResponseEvent_SessionEnd:
			// Notification only; no result is sent.
			return nil
		}
	}
}

func permits(modes []mw.HttpResponseBodyMode, want mw.HttpResponseBodyMode) bool {
	for _, m := range modes {
		if m == want {
			return true
		}
	}
	return false
}

func contentLength(h []*mw.HttpHeader) int64 {
	for _, hh := range h {
		if hh.GetName() == "content-length" {
			var n int64
			for _, c := range hh.GetValue() {
				if c < '0' || c > '9' {
					return -1
				}
				n = n*10 + int64(c-'0')
			}
			return n
		}
	}
	return -1
}
