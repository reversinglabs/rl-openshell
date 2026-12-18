// rl-interceptor is the ReversingLabs gateway interceptor for NVIDIA OpenShell.
//
// It implements openshell.gateway_interceptor.v1.GatewayInterceptor and binds
// to five control-plane RPCs:
//
//	CreateSandbox          modify_operation: inject the RL network_middlewares entries into the new sandbox policy
//	                       validate:         deny sandboxes whose image digest has no approved RL verdict (rl_unapproved_image)
//	UpdateConfig           validate:         deny policy or setting changes that weaken RL controls (rl_policy_weakened):
//	                                         removing/altering RL middleware entries, on_error=fail_open, package-registry
//	                                         egress that bypasses the verified mirror, proposal_approval_mode=auto
//	SubmitPolicyAnalysis   modify_operation: annotate agent proposals whose host RL classifies malicious or suspicious
//	                                         (security_notes), so they can never auto-approve; optionally deny them
//	ApproveDraftChunk      validate:         resolve the chunk through the gateway API and deny approval of a
//	ApproveAllDraftChunks                    malicious or suspicious destination (rl_reputation_denied)
//
// Operation payloads arrive as ProtoJSON (lowerCamelCase) with secret fields
// stripped; patches are RFC 6902 applied atomically by the gateway.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	datamodelv1 "github.com/reversinglabs/rl-openshell/gen/datamodelv1"
	ic "github.com/reversinglabs/rl-openshell/gen/interceptorv1"
	openshellv1 "github.com/reversinglabs/rl-openshell/gen/openshellv1"
	"github.com/reversinglabs/rl-openshell/internal/extauth"
	"github.com/reversinglabs/rl-openshell/internal/extproto"
	"github.com/reversinglabs/rl-openshell/internal/hostname"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

const (
	implName = "reversinglabs/rl-interceptor"
	version  = "0.1.0"
	svc      = "openshell.v1.OpenShell"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// Baseline is the operator-supplied file (JSON or YAML converted to JSON)
// holding the RL middleware entries every sandbox must carry, in ProtoJSON
// shape of SandboxPolicy.networkMiddlewares, plus the hosts that must stay
// behind the verified mirror.
type Baseline struct {
	NetworkMiddlewares     map[string]map[string]any `json:"networkMiddlewares"`
	MirroredHosts          []string                  `json:"mirroredHosts"` // e.g. pypi.org, files.pythonhosted.org, registry.npmjs.org, huggingface.co, cdn-lfs.huggingface.co
	RequireApprovedImage   bool                      `json:"requireApprovedImage"`
	DenyMaliciousProposals bool                      `json:"denyMaliciousProposals"`
}

type server struct {
	ic.UnimplementedGatewayInterceptorServer
	log      *slog.Logger
	base     Baseline
	store    verdict.Store
	intel    *rlclient.Intelligence
	gateway  openshellv1.OpenShellClient // optional; needed for ApproveDraftChunk resolution
	gwToken  string
	audience string
	repCache *repCache
}

func (s *server) Describe(_ context.Context, req *ic.DescribeRequest) (*ic.InterceptorManifest, error) {
	if err := extproto.ValidateGateway(req.GetGateway(), extproto.InterceptorContract); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "gateway protocol mismatch: %v", err)
	}
	b := func(id, method string, phases ...ic.GatewayInterceptorPhase) *ic.InterceptorBinding {
		return &ic.InterceptorBinding{Id: id, Selector: &ic.InterceptorSelector{Rpc: svc + "/" + method}, Phases: phases, FailurePolicy: "fail_closed"}
	}
	return &ic.InterceptorManifest{
		Name: implName, FailurePolicy: "fail_closed", ExpectedAudience: s.audience,
		Extension: extproto.Metadata(extproto.InterceptorContract, implName, version),
		Bindings: []*ic.InterceptorBinding{
			b("rl-create-sandbox", "CreateSandbox", ic.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_MODIFY_OPERATION, ic.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_VALIDATE),
			b("rl-update-config", "UpdateConfig", ic.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_VALIDATE),
			b("rl-submit-policy-analysis", "SubmitPolicyAnalysis", ic.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_MODIFY_OPERATION),
			b("rl-approve-draft-chunk", "ApproveDraftChunk", ic.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_VALIDATE),
			b("rl-approve-all-draft-chunks", "ApproveAllDraftChunks", ic.GatewayInterceptorPhase_GATEWAY_INTERCEPTOR_PHASE_VALIDATE),
		},
	}, nil
}

func allow(annot map[string]string) *ic.InterceptorResult {
	return &ic.InterceptorResult{Allowed: true, LogAnnotations: annot}
}

func deny(code, reason string) *ic.InterceptorResult {
	return &ic.InterceptorResult{Allowed: false, StatusCode: "PERMISSION_DENIED", Reason: code + ": " + reason,
		LogAnnotations: map[string]string{"rl_reason_code": code}}
}

func (s *server) Evaluate(ctx context.Context, ev *ic.InterceptorEvaluation) (*ic.InterceptorResult, error) {
	if ev.GetService() != svc {
		return allow(nil), nil
	}
	var op map[string]any
	var phase string
	switch p := ev.GetPhase().(type) {
	case *ic.InterceptorEvaluation_ModifyOperation:
		op, phase = p.ModifyOperation.GetProposedOperation().AsMap(), "modify"
	case *ic.InterceptorEvaluation_Validate:
		op, phase = p.Validate.GetProposedOperation().AsMap(), "validate"
	default:
		return allow(nil), nil
	}
	key := ev.GetMethod() + "/" + phase
	s.log.Info("evaluate", "binding", ev.GetBindingId(), "method", ev.GetMethod(), "phase", phase, "principal", ev.GetPrincipal()["kind"])
	switch key {
	case "CreateSandbox/modify":
		return s.injectMiddlewares(op), nil
	case "CreateSandbox/validate":
		return s.validateCreate(op), nil
	case "UpdateConfig/validate":
		return s.validateUpdate(op), nil
	case "SubmitPolicyAnalysis/modify":
		return s.flagProposals(ctx, op), nil
	case "ApproveDraftChunk/validate":
		return s.validateApproval(ctx, op, []string{str(op["chunkId"])}), nil
	case "ApproveAllDraftChunks/validate":
		var ids []string
		if list, ok := op["approvals"].([]any); ok {
			for _, a := range list {
				if m, ok := a.(map[string]any); ok {
					ids = append(ids, str(m["chunkId"]))
				}
			}
		}
		return s.validateApproval(ctx, op, ids), nil
	}
	return allow(nil), nil
}

// --- CreateSandbox ---------------------------------------------------------

func (s *server) injectMiddlewares(op map[string]any) *ic.InterceptorResult {
	spec, _ := op["spec"].(map[string]any)
	policy, _ := spec["policy"].(map[string]any)
	existing, _ := policy["networkMiddlewares"].(map[string]any)
	var patches []*ic.JsonPatch
	if spec == nil {
		v, _ := structpb.NewValue(map[string]any{"policy": map[string]any{"networkMiddlewares": toAny(s.base.NetworkMiddlewares)}})
		patches = append(patches, &ic.JsonPatch{Op: "add", Path: "/spec", Value: v})
	} else if policy == nil {
		v, _ := structpb.NewValue(map[string]any{"networkMiddlewares": toAny(s.base.NetworkMiddlewares)})
		patches = append(patches, &ic.JsonPatch{Op: "add", Path: "/spec/policy", Value: v})
	} else if existing == nil {
		v, _ := structpb.NewValue(toAny(s.base.NetworkMiddlewares))
		patches = append(patches, &ic.JsonPatch{Op: "add", Path: "/spec/policy/networkMiddlewares", Value: v})
	} else {
		for k, entry := range s.base.NetworkMiddlewares {
			if _, ok := existing[k]; ok {
				continue
			}
			v, _ := structpb.NewValue(toAny(map[string]map[string]any{k: entry})[k])
			patches = append(patches, &ic.JsonPatch{Op: "add", Path: "/spec/policy/networkMiddlewares/" + escape(k), Value: v})
		}
	}
	return &ic.InterceptorResult{Allowed: true, Patches: patches,
		LogAnnotations: map[string]string{"rl_injected_middlewares": fmt.Sprint(len(patches))}}
}

func (s *server) validateCreate(op map[string]any) *ic.InterceptorResult {
	spec, _ := op["spec"].(map[string]any)
	policy, _ := spec["policy"].(map[string]any)
	if r := s.checkMiddlewares(policy); r != nil {
		return r
	}
	if host := s.unmirroredEgress(policy); host != "" {
		return deny("rl_policy_weakened", "network policy reaches "+host+" directly; package and model traffic must go through verified mirror")
	}
	if !s.base.RequireApprovedImage {
		return allow(nil)
	}
	tmpl, _ := spec["template"].(map[string]any)
	image := str(tmpl["image"])
	if image == "" {
		// Image admission requires an explicit pinned image, including for gateway defaults.
		return deny("rl_unapproved_image", "empty image not allowed when image admission enabled")
	}
	digest := imageDigest(image)
	if digest == "" {
		return deny("rl_unapproved_image", "image must be pinned by @sha256 digest: "+image)
	}
	v, err := s.store.Get(digest)
	if err != nil || !v.Approved() || v.ArtifactKind != "image" {
		return deny("rl_unapproved_image", "no approved Spectra Assure verdict for "+image)
	}
	return allow(map[string]string{"rl_image_digest": digest, "rl_verdict_source": string(v.Source)})
}

// --- UpdateConfig -----------------------------------------------------------

func (s *server) validateUpdate(op map[string]any) *ic.InterceptorResult {
	if str(op["settingKey"]) == "proposal_approval_mode" {
		if sv, _ := op["settingValue"].(map[string]any); str(sv["stringValue"]) == "auto" {
			return deny("rl_policy_weakened", "proposal_approval_mode=auto bypasses RL review of agent proposals")
		}
	}
	if policy, ok := op["policy"].(map[string]any); ok {
		if r := s.checkMiddlewares(policy); r != nil {
			return r
		}
		if host := s.unmirroredEgress(policy); host != "" {
			return deny("rl_policy_weakened", "network policy reaches "+host+" directly; package and model traffic must go through the verified mirror")
		}
	}
	if ops, ok := op["mergeOperations"].([]any); ok && len(ops) > 0 {
		// Merge operations can touch network_policies piecemeal; require the
		// full policy form for anything RL governs.
		return deny("rl_policy_weakened", "merge operations are not permitted on RL-governed sandboxes; send the full policy")
	}
	return allow(nil)
}

func (s *server) checkMiddlewares(policy map[string]any) *ic.InterceptorResult {
	if policy == nil {
		return nil
	}
	mws, _ := policy["networkMiddlewares"].(map[string]any)
	for k, want := range s.base.NetworkMiddlewares {
		got, ok := mws[k].(map[string]any)
		if !ok {
			return deny("rl_policy_weakened", "required middleware entry "+k+" is missing")
		}
		if str(got["middleware"]) != str(want["middleware"]) {
			return deny("rl_policy_weakened", "middleware entry "+k+" must reference "+str(want["middleware"]))
		}
		if strings.EqualFold(str(got["onError"]), "fail_open") {
			return deny("rl_policy_weakened", "middleware entry "+k+" must not be fail_open")
		}
	}
	return nil
}

func (s *server) unmirroredEgress(policy map[string]any) string {
	rules, _ := policy["networkPolicies"].(map[string]any)
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		eps, _ := rm["endpoints"].([]any)
		for _, e := range eps {
			em, _ := e.(map[string]any)
			raw := str(em["host"])
			if raw == "" {
				continue
			}
			if strings.IndexFunc(raw, func(r rune) bool {
				return r > unicode.MaxASCII || unicode.IsSpace(r) || r == '@' || r == '/'
			}) >= 0 {
				return raw
			}
			// Preserve IP-only policy handling, including scoped IPv6 literals.
			ipHost := raw
			if h, _, err := net.SplitHostPort(ipHost); err == nil {
				ipHost = h
			}
			if strings.HasPrefix(ipHost, "[") && strings.HasSuffix(ipHost, "]") {
				ipHost = ipHost[1 : len(ipHost)-1]
			}
			ipBase, zone, scoped := strings.Cut(ipHost, "%")
			zoneValid := zone != "" && strings.IndexFunc(zone, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
			}) == -1
			if net.ParseIP(ipHost) != nil || (scoped && zoneValid && strings.Contains(ipBase, ":") && net.ParseIP(ipBase) != nil) {
				continue
			}
			h, ok := hostname.Canonical(raw)
			if !ok {
				return raw
			}
			for _, m := range s.base.MirroredHosts {
				if hostname.MatchesListed(h, m) {
					return h
				}
			}
		}
	}
	return ""
}

// --- Proposals --------------------------------------------------------------

var errNoIntelligence = errors.New("no Spectra Intelligence client configured")

func reviewBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(400 * time.Millisecond)
	if incoming, ok := ctx.Deadline(); ok && incoming.Add(-50*time.Millisecond).Before(deadline) {
		deadline = incoming.Add(-50 * time.Millisecond)
	}
	return context.WithDeadline(ctx, deadline)
}

func (s *server) reputation(ctx context.Context, hosts []string) (map[string]rlclient.NetworkReputation, []string, error) {
	out := map[string]rlclient.NetworkReputation{}
	var requested, miss []string
	seen := map[string]bool{}
	for _, host := range hosts {
		h, ok := hostname.Canonical(host)
		if !ok || seen[h] {
			continue
		}
		seen[h] = true
		requested = append(requested, h)
	}
	if s.intel == nil {
		return out, requested, errNoIntelligence
	}
	for _, h := range requested {
		if r, ok := s.repCache.get(h); ok {
			out[h] = r
		} else if !s.repCache.missing(h) {
			miss = append(miss, h)
		}
	}
	var lookupErr error
	if len(miss) > 0 {
		for start := 0; start < len(miss); start += 100 {
			end := start + 100
			if end > len(miss) {
				end = len(miss)
			}
			batch := miss[start:end]
			reps, err := s.intel.NetworkReputationQuery(ctx, batch)
			if err != nil {
				s.log.Warn("tca-0407 lookup failed", "err", err)
				lookupErr = err
				break
			}
			returned := make(map[string]rlclient.NetworkReputation, len(reps))
			wanted := make(map[string]bool, len(batch))
			for _, h := range batch {
				wanted[h] = true
			}
			for _, r := range reps {
				h, ok := hostname.Canonical(r.RequestedNetworkLocation)
				if !ok || !wanted[h] {
					continue
				}
				r.RequestedNetworkLocation = h
				returned[h] = r
				s.repCache.put(r)
			}
			for _, h := range batch {
				if r, ok := returned[h]; ok {
					out[h] = r
				} else {
					s.repCache.putMissing(h)
				}
			}
		}
	}
	var unanswered []string
	for _, h := range requested {
		if _, ok := out[h]; !ok {
			unanswered = append(unanswered, h)
		}
	}
	// Proposal review still indexes answers by the original endpoint spelling.
	for _, host := range hosts {
		if h, ok := hostname.Canonical(host); ok {
			if r, answered := out[h]; answered {
				out[host] = r
			}
		}
	}
	return out, unanswered, lookupErr
}

func chunkHosts(chunk map[string]any) []string {
	var hosts []string
	rule, _ := chunk["proposedRule"].(map[string]any)
	eps, _ := rule["endpoints"].([]any)
	for _, e := range eps {
		em, _ := e.(map[string]any)
		hosts = append(hosts, str(em["host"]))
	}
	return hosts
}

func (s *server) flagProposals(ctx context.Context, op map[string]any) *ic.InterceptorResult {
	ctx, cancel := reviewBudget(ctx)
	defer cancel()
	chunks, _ := op["proposedChunks"].([]any)
	if len(chunks) == 0 {
		return allow(nil)
	}
	var all []string
	for _, c := range chunks {
		cm, _ := c.(map[string]any)
		all = append(all, chunkHosts(cm)...)
	}
	reps, _, _ := s.reputation(ctx, all)
	var patches []*ic.JsonPatch
	flagged := 0
	unreviewed := 0
	for i, c := range chunks {
		cm, _ := c.(map[string]any)
		var notes []string
		chunkFlagged, chunkUnreviewed := false, false
		for _, h := range chunkHosts(cm) {
			r, ok := reps[h]
			canonical, valid := hostname.Canonical(h)
			if !valid || hostname.NeedsReview(canonical) || !ok {
				notes = append(notes, fmt.Sprintf("ReversingLabs: review unavailable for %s", h))
				chunkUnreviewed = true
			}
			if r.Classification != "malicious" && r.Classification != "suspicious" {
				continue
			}
			chunkFlagged = true
			note := fmt.Sprintf("ReversingLabs: %s classified %s (%s, threat level %d)", h, r.Classification, r.ThreatName, r.ThreatLevel)
			if r.Classification == "malicious" && s.base.DenyMaliciousProposals {
				return deny("rl_reputation_denied", note)
			}
			notes = append(notes, note)
		}
		if chunkFlagged {
			flagged++
		}
		if chunkUnreviewed {
			unreviewed++
		}
		if len(notes) > 0 {
			note := strings.Join(notes, "; ")
			existing := str(cm["securityNotes"])
			if existing != "" {
				note = existing + "; " + note
			}
			v, _ := structpb.NewValue(note)
			opName := "add"
			if existing != "" {
				opName = "replace"
			}
			patches = append(patches, &ic.JsonPatch{Op: opName, Path: fmt.Sprintf("/proposedChunks/%d/securityNotes", i), Value: v})
		}
	}
	return &ic.InterceptorResult{Allowed: true, Patches: patches, LogAnnotations: map[string]string{"rl_flagged_proposals": fmt.Sprint(flagged), "rl_unreviewed_proposals": fmt.Sprint(unreviewed)}}
}

func (s *server) validateApproval(ctx context.Context, op map[string]any, chunkIDs []string) (result *ic.InterceptorResult) {
	ctx, cancel := reviewBudget(ctx)
	defer cancel()
	defer func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result = deny("rl_reviewer_unavailable", "review budget exceeded")
			result.LogAnnotations["rl_review_budget_exceeded"] = "true"
		}
	}()
	if s.gateway == nil {
		return deny("rl_reviewer_unavailable", "rl-interceptor has no gateway client configured; cannot resolve proposal destinations")
	}
	if len(chunkIDs) == 0 {
		return deny("rl_reviewer_unavailable", "no policy chunks requested for review")
	}
	want := map[string]bool{}
	for _, id := range chunkIDs {
		if id == "" {
			return deny("rl_reviewer_unavailable", "empty policy chunk ID")
		}
		want[id] = true
	}
	ws := "default"
	if w, ok := op["workspaceScope"].(map[string]any); ok && str(w["workspace"]) != "" {
		ws = str(w["workspace"])
	}
	gctx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+s.gwToken)
	draft, err := s.gateway.GetDraftPolicy(gctx, &openshellv1.GetDraftPolicyRequest{
		Sandbox:        str(op["sandbox"]),
		WorkspaceScope: &datamodelv1.WorkspaceSelector{Selection: &datamodelv1.WorkspaceSelector_Workspace{Workspace: ws}},
	})
	if err != nil {
		return deny("rl_reviewer_unavailable", "GetDraftPolicy failed: "+err.Error())
	}
	tokens := map[string][]string{}
	if token := str(op["reviewToken"]); token != "" {
		for _, id := range chunkIDs {
			tokens[id] = append(tokens[id], token)
		}
	}
	if approvals, ok := op["approvals"].([]any); ok {
		for _, a := range approvals {
			if approval, ok := a.(map[string]any); ok {
				id := str(approval["chunkId"])
				tokens[id] = append(tokens[id], str(approval["reviewToken"]))
			}
		}
	}
	var hosts []string
	seenHosts := map[string]bool{}
	for _, ch := range draft.GetChunks() {
		if !want[ch.GetId()] {
			continue
		}
		delete(want, ch.GetId())
		for _, token := range tokens[ch.GetId()] {
			if token != "" && ch.GetReviewToken() != "" && token != ch.GetReviewToken() {
				return deny("rl_reviewer_unavailable", "review token differs from reviewed draft for chunk "+ch.GetId())
			}
		}
		endpoints := ch.GetProposedRule().GetEndpoints()
		if len(endpoints) == 0 {
			return deny("rl_reviewer_unavailable", "policy chunk has no destinations to review: "+ch.GetId())
		}
		for _, ep := range endpoints {
			host := ep.GetHost()
			h, ok := hostname.Canonical(host)
			if !ok || hostname.NeedsReview(h) {
				return deny("rl_reviewer_unavailable", fmt.Sprintf("destination %q requires explicit review", host))
			}
			if !seenHosts[h] {
				seenHosts[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	if len(want) != 0 {
		return deny("rl_reviewer_unavailable", "requested policy chunk is missing from draft")
	}
	reps, unanswered, err := s.reputation(ctx, hosts)
	if err != nil {
		return deny("rl_reviewer_unavailable", "reputation lookup failed: "+err.Error())
	}
	if len(unanswered) > 0 {
		return deny("rl_reviewer_unavailable", "reputation answer missing for "+strings.Join(unanswered, ", "))
	}
	for _, h := range hosts {
		r := reps[h]
		switch r.Classification {
		case "malicious", "suspicious":
			return deny("rl_reputation_denied", fmt.Sprintf("%s is classified %s by ReversingLabs (%s)", h, r.Classification, r.ThreatName))
		case "known", "unknown":
		default:
			return deny("rl_reviewer_unavailable", fmt.Sprintf("%s has an unsupported reputation classification %q", h, r.Classification))
		}
	}
	return allow(map[string]string{"rl_reviewed_hosts": fmt.Sprint(len(hosts))})
}

// --- helpers ---------------------------------------------------------------

func str(v any) string { s, _ := v.(string); return s }

func escape(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

func imageDigest(ref string) string {
	if i := strings.Index(ref, "@sha256:"); i >= 0 {
		return strings.ToLower(ref[i+len("@sha256:"):])
	}
	return ""
}

func toAny(m map[string]map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func loadBaseline(path string) (Baseline, error) {
	b := Baseline{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(raw, &b)
}

func transportConfig(getenv func(string) string) (ticloudURL string, gatewayTLS bool, err error) {
	ticloudURL = getenv("RL_TICLOUD_URL")
	gatewayTLS = getenv("RL_GATEWAY_CA") != ""
	allowInsecure := getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true"
	if ticloudURL != "" {
		u, parseErr := url.Parse(ticloudURL)
		if parseErr != nil {
			return "", false, errors.New("RL_TICLOUD_URL cannot be parsed; RL_ALLOW_INSECURE_TRANSPORT does not bypass URL parse errors")
		}
		if (u.Scheme != "https" || u.Hostname() == "") && !allowInsecure {
			return "", false, errors.New("RL_TICLOUD_URL requires https and a hostname; set RL_ALLOW_INSECURE_TRANSPORT=true to allow insecure transport")
		}
	}
	if getenv("RL_GATEWAY_GRPC") != "" && !gatewayTLS && !allowInsecure {
		return "", false, errors.New("RL_GATEWAY_GRPC requires RL_GATEWAY_CA; set RL_ALLOW_INSECURE_TRANSPORT=true to allow insecure transport")
	}
	return ticloudURL, gatewayTLS, nil
}

func warnInsecureTransport(log *slog.Logger, getenv func(string) string) {
	if getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true" {
		log.Warn("RL_ALLOW_INSECURE_TRANSPORT=true relaxes transport checks", "checks", []string{
			"RL_TICLOUD_URL may use HTTP or lack a hostname",
			"RL_GATEWAY_GRPC may use plaintext without RL_GATEWAY_CA regardless of RL_GATEWAY_TOKEN",
		})
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ticloudURL, gatewayTLS, err := transportConfig(os.Getenv)
	if err != nil {
		log.Error("transport configuration", "err", err)
		os.Exit(1)
	}
	warnInsecureTransport(log, os.Getenv)
	listen := env("RL_LISTEN", ":18081")
	registration := env("RL_REGISTRATION_NAME", "rl-governance")
	audience := env("RL_AUDIENCE", "urn:openshell:extension:interceptor:"+registration)
	base, err := loadBaseline(env("RL_BASELINE", "/etc/rl-openshell/baseline.json"))
	if err != nil {
		log.Error("baseline", "err", err)
		os.Exit(1)
	}
	store, err := verdict.OpenFile(env("RL_VERDICT_STORE", "/var/lib/rl-openshell/verdicts.json"))
	if err != nil {
		log.Error("verdict store", "err", err)
		os.Exit(1)
	}
	srv := &server{log: log, base: base, store: store, audience: audience, repCache: newRepCache(4096, time.Now)}
	if u, p := os.Getenv("RL_TICLOUD_USER"), os.Getenv("RL_TICLOUD_PASSWORD"); u != "" {
		srv.intel = rlclient.NewIntelligence(u, p, os.Getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true")
		if ticloudURL != "" { // T1000 / ThreatDB appliance in air-gapped sites
			srv.intel.BaseURL = ticloudURL
		}
	}
	if gw := os.Getenv("RL_GATEWAY_GRPC"); gw != "" {
		var dial grpc.DialOption = grpc.WithTransportCredentials(insecure.NewCredentials())
		if gatewayTLS {
			creds, err := credentials.NewClientTLSFromFile(os.Getenv("RL_GATEWAY_CA"), "")
			if err != nil {
				log.Error("gateway ca", "err", err)
				os.Exit(1)
			}
			dial = grpc.WithTransportCredentials(creds)
		}
		conn, err := grpc.NewClient(gw, dial)
		if err != nil {
			log.Error("gateway client", "err", err)
			os.Exit(1)
		}
		srv.gateway, srv.gwToken = openshellv1.NewOpenShellClient(conn), os.Getenv("RL_GATEWAY_TOKEN")
	}

	v, err := extauth.ServerVerifier(audience, os.Getenv)
	if err != nil {
		log.Error("extension authentication configuration", "err", err)
		os.Exit(1)
	}
	var unary grpc.UnaryServerInterceptor
	var stream grpc.StreamServerInterceptor
	if v != nil {
		v.AllowKind = map[string]bool{"gateway": true}
		unary, stream = v.UnaryInterceptor(), v.StreamInterceptor()
	} else {
		log.Warn("RL_ALLOW_INSECURE_DEV_AUTH=true: running WITHOUT extension token verification (isolated lab only)")
		unary, stream = extauth.Insecure()
	}
	opts := []grpc.ServerOption{grpc.UnaryInterceptor(unary), grpc.StreamInterceptor(stream)}
	if c, k := os.Getenv("RL_TLS_CERT"), os.Getenv("RL_TLS_KEY"); c != "" {
		creds, err := credentials.NewServerTLSFromFile(c, k)
		if err != nil {
			log.Error("tls", "err", err)
			os.Exit(1)
		}
		opts = append(opts, grpc.Creds(creds))
	}
	gs := grpc.NewServer(opts...)
	ic.RegisterGatewayInterceptorServer(gs, srv)
	hs := health.NewServer()
	healthpb.RegisterHealthServer(gs, hs)
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
	log.Info("rl-interceptor listening", "addr", listen, "audience", audience, "gateway_client", srv.gateway != nil, "intelligence", srv.intel != nil)
	if err := gs.Serve(ln); err != nil {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}
