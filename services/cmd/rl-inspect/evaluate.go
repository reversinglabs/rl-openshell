package main

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"time"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"github.com/reversinglabs/rl-openshell/internal/filetype"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

// Reason codes returned to the sandbox. OpenShell relays reason_code (not
// free-form reason), so these are the vocabulary agents and operators see.
const (
	rcMalicious     = "rl_malicious"
	rcSuspicious    = "rl_suspicious"
	rcTypeDenied    = "rl_type_denied"
	rcUnknownHold   = "rl_unknown_hold"
	rcUninspectable = "rl_uninspectable"
	rcOversize      = "rl_oversize"
)

// outcome is the engine's answer for one body, independent of transport
// (request body, whole response body).
type outcome struct {
	deny       bool
	reasonCode string
	reason     string
	findings   []*mw.Finding
	metadata   map[string]string
}

func (o *outcome) finding(t, label, sev string) {
	o.findings = append(o.findings, &mw.Finding{Type: t, Label: label, Count: 1, Confidence: "high", Severity: sev})
}

// engine holds the clients; it is shared by both gRPC services.
type engine struct {
	insight     *rlclient.Insight
	destination destinationClient
	store       verdict.Store
	fastTimeout time.Duration // budget for the hash lookup inside the 500 ms registration
	log         *slog.Logger
}

func hashes(b []byte) (sha1hex, sha256hex string) {
	h1 := sha1.Sum(b)
	h2 := sha256.Sum256(b)
	return hex.EncodeToString(h1[:]), hex.EncodeToString(h2[:])
}

// evaluate implements the decision ladder:
//
//  1. empty body -> allow
//  2. file-type policy for the destination -> rl_type_denied
//  3. verdict store (malicious/revoked prior decisions) -> deny
//  4. Insight hash lookup (local threat DB, milliseconds) -> rl_malicious / rl_suspicious
//  5. fast path: unknown of an allowed type -> allow with finding
//     deep path: Insight /scan (Spectra Core decomposition) -> verdict; timeout -> rl_unknown_hold
//
// In observe mode every deny becomes a finding plus metadata would_deny=<code>.
func (e *engine) evaluate(ctx context.Context, cfg *Config, body []byte, requestID string) *outcome {
	o := &outcome{metadata: map[string]string{"rl_path": cfg.Path, "rl_mode": cfg.Mode}}
	if len(body) == 0 {
		return o
	}
	s1, s256 := hashes(body)
	o.metadata["rl_sha256"] = s256

	kind := filetype.Identify(body)
	o.metadata["rl_file_kind"] = string(kind)
	if cfg.denies(kind) {
		o.deny, o.reasonCode, o.reason = true, rcTypeDenied, "file type "+string(kind)+" is not allowed for this destination"
		o.finding("rl.type_denied", "file type not allowed: "+string(kind), "medium")
		return e.finish(cfg, o)
	}

	// 3. prior verdict
	if v, err := e.store.Get(s256); err == nil {
		switch {
		case v.Revoked || v.Classification == verdict.Malicious:
			o.deny, o.reasonCode, o.reason = true, rcMalicious, "known malicious ("+v.ThreatName+")"
			o.finding("rl.malicious", "classified malicious: "+v.ThreatName, "critical")
			return e.finish(cfg, o)
		}
	}

	// 4. Insight hash lookup
	lctx, cancel := context.WithTimeout(ctx, e.fastTimeout)
	res, err := e.insight.LookupSHA1(lctx, s1)
	cancel()
	if err == nil {
		switch strings.ToLower(res.Classification) {
		case "malicious":
			name := threatName(res)
			_ = e.store.Put(&verdict.Verdict{SHA256: s256, SHA1: s1, Classification: verdict.Malicious, ThreatName: name,
				Source: verdict.SourceInsight, ArtifactKind: "body"})
			o.deny, o.reasonCode, o.reason = true, rcMalicious, "Insight hash lookup: malicious "+name
			o.finding("rl.malicious", "classified malicious: "+name, "critical")
			return e.finish(cfg, o)
		case "suspicious":
			o.finding("rl.suspicious", "classified suspicious: "+threatName(res), "high")
			if cfg.DenySuspicious {
				o.deny, o.reasonCode, o.reason = true, rcSuspicious, "Insight hash lookup: suspicious"
				return e.finish(cfg, o)
			}
		}
	} else {
		e.log.Warn("insight lookup failed", "request_id", requestID, "err", err)
		o.metadata["rl_lookup_error"] = "true"
		o.finding("rl.lookup_unavailable", "hash lookup unavailable", "medium")
	}

	// 5. fast path ends here
	if cfg.Path == "fast" {
		if err != nil && cfg.OnLookupError == "hold" {
			o.deny, o.reasonCode, o.reason = true, rcUnknownHold, "hash lookup unavailable"
			return e.finish(cfg, o)
		}
		if cfg.AllowUnknown {
			o.finding("rl.unknown_allowed", "unknown content of allowed type passed on fast path", "informational")
			return o
		}
		o.deny, o.reasonCode, o.reason = true, rcUnknownHold, "unknown content and allow_unknown=false"
		return e.finish(cfg, o)
	}

	// deep path: static decomposition of the body
	scan, err := e.insight.Scan(ctx, body, requestID)
	switch {
	case errors.Is(err, rlclient.ErrInsightTooLarge):
		o.deny, o.reasonCode, o.reason = true, rcOversize, "body exceeds Insight max upload size"
	case err != nil:
		e.log.Warn("insight scan failed", "request_id", requestID, "err", err)
		o.deny, o.reasonCode, o.reason = true, rcUnknownHold, "analysis did not complete in time: "+err.Error()
		o.finding("rl.unknown_hold", "deep analysis did not complete", "medium")
	default:
		o.metadata["rl_file_type"] = scan.FileType
		o.metadata["rl_scan_classification"] = strings.ToLower(scan.Classification)
		switch strings.ToLower(scan.Classification) {
		case "malicious":
			name := threatName(scan)
			_ = e.store.Put(&verdict.Verdict{SHA256: s256, SHA1: s1, Classification: verdict.Malicious, ThreatName: name,
				Source: verdict.SourceInsight, ArtifactKind: "body"})
			o.deny, o.reasonCode, o.reason = true, rcMalicious, "Insight scan: malicious "+name
			o.finding("rl.malicious", "classified malicious: "+name, "critical")
		case "suspicious":
			o.finding("rl.suspicious", "scan classified suspicious", "high")
			if cfg.DenySuspicious {
				o.deny, o.reasonCode, o.reason = true, rcSuspicious, "Insight scan: suspicious"
			}
		case "ok":
			// This request's evidence is not a reusable authorization.
			o.metadata["rl_classification"] = "known"
			o.metadata["rl_analysis_method"] = "fie_scan"
		default:
			o.deny, o.reasonCode, o.reason = true, rcUnknownHold, "unsupported analysis classification"
		}
	}
	return e.finish(cfg, o)
}

// finish applies observe mode: convert a deny into a finding.
func (e *engine) finish(cfg *Config, o *outcome) *outcome {
	if o.deny && cfg.Mode == "observe" {
		o.metadata["rl_would_deny"] = o.reasonCode
		o.finding("rl.observe_would_deny", "observe mode: would deny with "+o.reasonCode, "medium")
		o.deny, o.reasonCode = false, ""
	}
	return o
}

func threatName(r *rlclient.InsightResult) string {
	if r != nil && r.ThreatDetails != nil {
		return r.ThreatDetails.ThreatName
	}
	return "unnamed"
}
