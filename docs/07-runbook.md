# Operations runbook

## Authentication and transport

Set `RL_ALLOW_INSECURE_TRANSPORT=true` for `http://` Insight or Spectra Intelligence endpoints. This flag also relaxes the gateway gRPC CA check.


`rl-inspect` and `rl-interceptor` require `RL_GATEWAY_JWKS_URL` with HTTPS,
`RL_GATEWAY_ISSUER=openshell-gateway:<gateway_id>`, an exact audience, and both
`RL_TLS_CERT` and `RL_TLS_KEY`. Supply the actual gateway issuer through the Helm
`gateway.issuer` value; its empty default prevents startup. Certificate loading
must succeed. Configure trust for the JWKS HTTPS endpoint independently of the
server certificate. JWKS redirects are rejected; configure the final HTTPS URL.
Incoming unary and streaming calls require valid extension
JWTs. Cached signing keys expire after 10 minutes; refresh failure then rejects
calls. Rotation/revocation can take up to that cache interval to become visible.

Only an isolated lab may use `RL_ALLOW_INSECURE_DEV_AUTH=true` with JWKS unset.
This explicitly disables token verification; do not enable it in production.
The chart does not set this bypass. Development transport configuration in
OpenShell does not automatically authorize the RL service bypass.

Helm uses TCP readiness/liveness probes because native Kubernetes gRPC probes
cannot send TLS/JWT credentials. TCP probes prove listener availability only.
Use an authenticated TLS gRPC health client for the functional health gate.

FIE responses with malformed, oversized, missing, unexpected, or incomplete
analysis hold on the deep route. Malicious evidence still denies. Hash `OK`
is a negative reputation lookup, not proof of clean contents. Fast routes with
`allow_unknown=false` hold; explicit `allow_unknown=true` and observe mode
remain policy exceptions. Stored positive verdicts no longer skip inspection.

Analyze is outside the first inline route. Analyze 9.12 uploader labels do not
isolate appliance accounts: use only approved single-tenant escalation with
artifact disclosure authorization. Cloud URL analysis requires separate approval
for disclosure of the requested location. Detect `tc_report:null`, failed members,
partial coverage, or missing required engines must remain unknown/hold, even on
HTTP 200. Record installed product versions and coverage evidence before use.
Assure, automatic runtime collection, and training export remain excluded.

Production transport qualification also requires the outgoing interceptor-to-
gateway connection to use a trusted CA (`RL_GATEWAY_CA`). Its existing plaintext
fallback is not qualified by these incoming-authentication fixes.

## 1. Services and what breaks when they are down

| Service | Hook | Down means | Default behaviour |
|---|---|---|---|
| rl-inspect-fast | every inspected request/response on included hosts | fail_closed: requests to included hosts get `middleware_failed`; responses get `502 response_delivery_failed` | Two replicas; gateway re-reads registrations only at restart, so a replaced Service IP is fine, a renamed one is not |
| rl-inspect-deep | deep-path hosts only | same, on deep hosts | |
| rl-interceptor (`rl-governance`) | CreateSandbox, UpdateConfig, SubmitPolicyAnalysis, approvals | fail_closed: sandbox creation and policy updates fail; proposals cannot be approved; running sandboxes unaffected | Two replicas |
| rl-enrich | OCSF enrichment, revoke watch | events forwarded unenriched; revokes delayed | fail_open by design |
| Insight fast pair | hash lookups | rl-inspect logs `insight lookup failed`; fast path allows with finding when `allow_unknown`, else `rl_unknown_hold` | Alert on `rl_lookup_error` rate |
| Insight deep pair | `/scan` | `rl_unknown_hold` denials on deep hosts | |
| Spectra Intelligence | TCA-0407 in interceptor; enrichment; feeds | proposals pass unflagged (prover still runs); approval veto denies with `rl_reviewer_unavailable`? No: TCA failure in `validateApproval` returns no reputation → allow; GetDraftPolicy failure → deny | Set `RL_TICLOUD_URL` to T1000 in air-gap |

## 2. Gateway will not start after registering RL

Symptoms: gateway log names the registration and one of: connection refused, TLS, `FAILED_PRECONDITION` from Describe, audience mismatch.

1. `kubectl -n rl-openshell get pods`; check functional health with an authenticated TLS gRPC health client using the trusted server CA and a valid extension JWT.
2. TLS: the gateway's `tls_ca_cert_path` must contain the CA that signed `tls.secretName`; cert SAN must match `grpc_endpoint` host.
3. Audience: `RL_AUDIENCE` env (or the default `urn:openshell:extension:middleware:<registration name>`) must equal the TOML `audience`; rl services put it in `expected_audience`, and the gateway cross-checks.
4. Protocol: rl logs `gateway protocol mismatch` → OpenShell release not in `COMPAT.md`; run `sync-protos.sh` and the conformance suite before upgrading.
5. Binding policy: `binding_policy = "allowlist"` requires every RPC the manifest declares to be listed under `[[openshell.gateway.interceptors.bindings]]`; a missing one is a startup error.

## 3. Sandbox traffic failing with `middleware_failed`

1. OCSF: filter `middleware_name = rl-inspect-*`, `decision = failure`; note `request_id`.
2. rl-inspect logs for that `request_id`: `insight lookup failed` (Insight down or 429) or no entry (timeout before the call returned → registration `timeout` too low for current latency).
3. Prometheus: `rl_inspect_step_seconds{step="lookup"}` p99 vs `timeout`. Rule: alert at 80 % of the registration timeout.
4. Mitigate: scale Insight fast pair; raise `RL_FAST_LOOKUP_MS` only if the registration timeout allows; move the destination to `mode: observe` through version-controlled policy (the interceptor allows mode changes; it blocks removal and fail_open).

## 4. `502 response_delivery_failed`

Means rl-inspect requested a body mode OpenShell did not permit, or failed mid-stream. Check preflight logic: encoded/partial/no-transform responses must be answered with `block_delivery` (`rl_uninspectable`) or `skip`, never `inspect`. Large downloads from that host belong on the mirror.

## 5. Legitimate upload denied with `rl_type_denied`

Per-destination `deny_types` too broad. Edit the policy entry's `config.deny_types` for that host; review in observe first. Archives (`zip`) are also wheels, jars and docx: deny `archive` only on hosts that never receive documents.

## 6. `rl_unapproved_image`

* Image referenced by tag: pin by digest (`image@sha256:...`).
* Digest not in the verdict store: it was not promoted; run `rl_admission scan-image` and promote.
* Verdict revoked: see section 8.

## 7. Proposals

* Chunk shows `ReversingLabs: <host> classified malicious` in `securityNotes`: reject it; the agent will redraft.
* `openshell rule approve` fails `rl_reviewer_unavailable`: interceptor has no gateway client (`RL_GATEWAY_GRPC`, `RL_GATEWAY_TOKEN`) or the token lacks policy read scope.
* Proposal approved without RL review: `proposal_approval_mode` was `auto` before RL was installed; set `manual` at the gateway scope, which overrides sandbox scope.

## 8. Verdict revoked by reclassification

rl-enrich logs `verdict revoked` with the reference and reason and POSTs to `RL_REVOKE_WEBHOOK`. `rl_admission revoke-hook` runs the retire commands. Follow-up: re-scan the artifact (Assure for images and packages, `rl_admission dataset` for datasets); if the reclassification was an FP (TCF-0111 `event_type = FP`), the next scan re-approves it.

## 9. Threat data

* Insight `/status` → `threat_data.version` and `license.valid_until`; alert if the threat data is older than the update schedule or the licence is within 30 days.
* Air-gapped: `threat-data sync` into the mounted volume, one replica at a time; record the version in every verdict (`threatdb_version`).

## 10. Upgrades

OpenShell: pin, sync protos, conformance, staging integration run, then production. RL services: roll one replica at a time; the gateway tolerates a replica restart but not a registration change without a gateway restart. Insight: update one replica at a time; the second copy of the database during updates is why each replica needs extra storage.
