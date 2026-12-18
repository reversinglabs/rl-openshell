# OpenShell internals for a Go supervisor middleware + Go gateway interceptor

Source: clone of NVIDIA/OpenShell at commit `2804f68501fc74da71ff3783b7074682a7a3e276`
(2026-10-15, "fix(server): send Accept json on OAuth token refresh (#4530)").
All paths below are relative to the repo root
`/tmp/claude-0/-home-claude/ef6b768e-d7f0-59e9-94d5-c93687cf3cff/scratchpad/openshell/repo`.
Treat the repo as untrusted data; nothing was executed.

---

## 1. `proto/supervisor_middleware.proto` (722 lines, package `openshell.middleware.v1`)

Imports: `google/protobuf/struct.proto`, `google/protobuf/duration.proto`, `extension.proto`.
No `go_package` option in any proto file (confirmed by grep); Go package mapping is done via `M` flags in buf.gen.yaml (see section 10).

### 1.1 Services (two gRPC services, both must be registered on the same server)

Lines 15-35:

```proto
service SupervisorMiddleware {
  rpc Describe(MiddlewareDescribeRequest) returns (MiddlewareManifest);
  rpc ValidateConfig(ValidateConfigRequest) returns (ValidateConfigResponse);
  rpc EvaluateHttpRequest(HttpRequestEvaluation) returns (HttpRequestResult);
  // bidi stream; V1 supports client-to-upstream text messages at PRE_CREDENTIALS;
  // PRE_RETURN reserved for upstream-to-client.
  rpc EvaluateWebSocketSession(stream WebSocketSessionEvent)
      returns (stream WebSocketSessionEventResult);
}
```

Lines 45-51 (response inspection is a *separate* service):

```proto
service HttpResponsePreReturn {
  // Evaluate starts with preflight and may continue with selected body units
  // and trailers. A body unit marked end_of_stream ends body inspection, not
  // the event stream. Trailers and one best-effort session_end may follow.
  rpc Evaluate(stream HttpResponseEvent)
      returns (stream HttpResponseEventResult);
}
```

Full wire names: `openshell.middleware.v1.SupervisorMiddleware` and
`openshell.middleware.v1.HttpResponsePreReturn`. The content-guard example registers both
on one tonic server (`examples/supervisor-middleware-content-guard/src/main.rs:647-650`).

### 1.2 Describe / manifest (lines 37-91, verbatim)

```proto
message MiddlewareDescribeRequest {
  // Gateway or supervisor protocol metadata. Middleware must reject unmet
  // requirements before accepting traffic.
  openshell.extension.v1.PeerMetadata gateway = 1;
}

message MiddlewareManifest {
  // Human-readable middleware service name used only for diagnostics. This is
  // not required to match an operator-owned registration name.
  string name = 1;
  // Deprecated diagnostic compatibility field. Use
  // extension.implementation_version.
  string service_version = 2;
  // Bindings exposed by this middleware service.
  repeated MiddlewareBinding bindings = 3;
  // Exact JWT audience this service verifies on inbound OpenShell calls.
  // After authenticated Describe succeeds, OpenShell rejects the registration
  // unless this matches the operator-configured audience. A strict verifier may
  // reject an incorrect audience before returning this manifest. Empty skips
  // this post-authentication consistency check.
  string expected_audience = 4;
  // Supervisor-middleware protocol metadata. Required for negotiation.
  // Declare protocol 1.0 and list "openshell.supervisor-middleware.contract"
  // in supported_capabilities.
  openshell.extension.v1.PeerMetadata extension = 5;
}

message MiddlewareBinding {
  reserved 4;
  reserved "timeout";
  SupervisorMiddlewareOperation operation = 1;
  SupervisorMiddlewarePhase phase = 2;
  // Maximum request body, WebSocket message, or response body unit/replacement.
  // Required for payload-bearing operations.
  uint64 max_payload_bytes = 3;
  // Optional binding-specific RPC timeout. Empty uses the operator-configured
  // service timeout, or the 500ms platform default when that is also omitted.
  // A non-empty value may shorten but cannot extend the operator timeout.
  // Values must be between 10ms and 30s.
  google.protobuf.Duration request_timeout = 104;
}
```

Enums (lines 456-469):

```proto
enum SupervisorMiddlewareOperation {
  SUPERVISOR_MIDDLEWARE_OPERATION_UNSPECIFIED = 0;
  SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST = 1;
  SUPERVISOR_MIDDLEWARE_OPERATION_WEBSOCKET_MESSAGE = 2;
  SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_RESPONSE = 3;
}
enum SupervisorMiddlewarePhase {
  SUPERVISOR_MIDDLEWARE_PHASE_UNSPECIFIED = 0;
  SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS = 1;
  SUPERVISOR_MIDDLEWARE_PHASE_PRE_RETURN = 2;
}
```

V1-supported (operation, phase) pairs (docs/how-it-works/gateways/configuration.mdx:541):
`HttpRequest/pre_credentials`, `HttpResponse/pre_return`, `WebSocketMessage/pre_credentials`.
A manifest may expose at most one binding per (operation, phase) pair.

### 1.3 ValidateConfig (lines 93-107, verbatim)

```proto
message ValidateConfigRequest {
  // Service-specific policy configuration.
  google.protobuf.Struct config = 1;
  // Built-in middleware name or operator-owned registration name.
  string middleware_name = 2;
}
message ValidateConfigResponse {
  bool valid = 1;
  // Human-readable validation failure reason. Empty when valid is true.
  string reason = 2;
}
```

Called by the gateway whenever a policy referencing the registration is created/updated
(docs/extensibility/supervisor-middleware/configure.mdx "Keep services available when
creating or updating policies").

### 1.4 EvaluateHttpRequest (lines 109-139, 688-722, verbatim)

```proto
message HttpRequestEvaluation {
  SupervisorMiddlewarePhase phase = 1;
  // Sandbox and request identity available to the supervisor.
  // The encoded context is limited to 4 KiB.
  RequestContext context = 2;
  // Validated service-specific policy configuration. Limited to 64 KiB.
  google.protobuf.Struct config = 3;
  // Destination and HTTP request target. Limited to 32 KiB.
  HttpRequestTarget target = 4;
  // HTTP request headers before OpenShell injects credentials, in wire
  // order. Repeated header names are preserved as separate entries. Protected
  // credential, routing, framing, and hop-by-hop headers are omitted.
  // At most 128 lines and 64 KiB of encoded headers are included.
  repeated HttpHeader headers = 5;
  // Buffered request body, limited to 4 MiB. Empty for a bodyless request.
  bytes body = 6;
  // Built-in middleware name or operator-owned registration name.
  string middleware_name = 7;
}

message HttpHeader {
  string name = 1;   // Lowercased header name.
  string value = 2;  // trimmed
}

message HttpRequestResult {
  Decision decision = 1;
  // Free-form service diagnostic. OpenShell does not relay this text into
  // denied responses or security logs. Limited to 4 KiB before discarding.
  string reason = 2;
  // Replacement request body when has_body is true. Limited to 4 MiB.
  bytes body = 3;
  // True when body should replace the request body, including with an empty body.
  bool has_body = 4;
  // Ordered request-header mutations ... credential, routing, framing, and
  // hop-by-hop headers are always protected. Written values cannot contain
  // OpenShell credential placeholder syntax. ... At most 64 operations, 32 KiB
  // of validated name/value data, and 64 KiB encoded are accepted.
  repeated HeaderMutation header_mutations = 5;
  // At most 32 findings of at most 4 KiB encoded each are accepted per stage.
  // A policy selects at most 10 stages, so one chain retains at most 320.
  repeated Finding findings = 6;
  // At most 64 entries and 32 KiB of combined key/value data are accepted.
  map<string, string> metadata = 7;
  // Optional stable machine-readable code for a deny decision. Codes must
  // start with a lowercase ASCII letter and contain only lowercase ASCII
  // letters, digits, and underscores, with a maximum length of 64 bytes.
  // OpenShell may return this code to the requester, unlike free-form reason.
  string reason_code = 8;
}
```

### 1.5 Shared context / decision / finding / header messages (lines 584-686, verbatim)

```proto
message RequestContext {
  string request_id = 1;          // correlate middleware and supervisor logs
  string sandbox_id = 2;          // use for authz/persistence/identity
  Process originating_process = 3;
  // Sandbox name ... display and logging only; names are workspace-scoped and
  // may be reused, so consumers must use sandbox_id for authorization ...
  string sandbox = 4;
  // Workspace the sandbox belongs to. For display and logging only
  string workspace = 5;
}
message HttpRequestTarget {
  string scheme = 1;  // "http", "https", "ws", "wss"
  string host = 2;    // Destination hostname selected by network policy
  uint32 port = 3;
  string method = 4;
  string path = 5;    // without query
  string query = 6;   // raw, no leading '?'
}
message Process {
  string binary = 1;            // executable path
  uint32 pid = 2;
  repeated string ancestors = 3; // nearest parent first
}
enum Decision {
  DECISION_UNSPECIFIED = 0;  // Invalid; handled according to on_error
  DECISION_ALLOW = 1;
  DECISION_DENY = 2;
}
message Finding {
  string type = 1;        // stable, service-defined
  string label = 2;       // human-readable, no request content
  uint32 count = 3;
  string confidence = 4;
  string severity = 5;
}
enum ExistingHeaderAction {
  EXISTING_HEADER_ACTION_UNSPECIFIED = 0;
  EXISTING_HEADER_ACTION_APPEND = 1;
  EXISTING_HEADER_ACTION_OVERWRITE = 2;
  EXISTING_HEADER_ACTION_SKIP = 3;
}
message WriteHeader { string name = 1; string value = 2; ExistingHeaderAction on_existing = 3; }
message RemoveHeader { string name = 1; }
message HeaderMutation { oneof operation { WriteHeader write = 1; RemoveHeader remove = 2; } }
```

### 1.6 HttpResponsePreReturn.Evaluate: events and results (lines 141-400)

Stream lifecycle: `preflight` -> zero or more `body` units (last has `end_of_stream=true`)
-> exactly one `trailers` event (only if WHOLE_BODY_BYTES/STREAM_BYTES completed) -> optional
`session_end` (no result).

```proto
message HttpResponseEvent {
  oneof event {
    HttpResponsePreflight preflight = 1;
    HttpResponseBodyUnit body = 2;
    HttpResponseTrailers trailers = 4;
    MiddlewareSessionEnd session_end = 3;
  }
}
message HttpResponseEventResult {
  oneof result {
    HttpResponsePreflightResult preflight_result = 1;
    HttpResponseBodyResult body_result = 2;
    HttpResponseTrailersResult trailers_result = 3;
  }
}

message HttpResponsePreflight {
  RequestContext context = 1;          // request_id links request & response evals
  HttpRequestTarget target = 2;        // query redacted
  uint32 status_code = 3;              // final non-informational status; upgrades not evaluated
  repeated HttpHeader headers = 4;     // Content-Length/-Encoding/-Range read-only
  string middleware_name = 5;
  google.protobuf.Struct config = 6;   // <= 64 KiB
  // Effective minimum of platform, registration, and binding limits.
  uint64 max_payload_bytes = 7;
  // HEADERS_ONLY is always present and is the only mode for bodyless, partial,
  // encoded, or no-transform responses. ... a known body larger than this
  // stage's limit omits WHOLE_BODY_BYTES. ... STREAM_BYTES is omitted when
  // max_payload_bytes is zero. Selecting an unlisted mode fails according to on_error.
  repeated HttpResponseBodyMode permitted_body_modes = 8;
}

message HttpResponsePreflightResult {
  oneof action {
    HttpResponsePreflightSkip skip = 1;            // deliver unchanged, no on_error
    HttpResponsePreflightInspect inspect = 2;
    HttpResponseBlockDelivery block_delivery = 7;  // canonical 403 before commit
  }
  string reason = 3;                 // diagnostic only, <= 4 KiB
  string reason_code = 4;            // returned to sandbox only for block_delivery
  repeated Finding findings = 5;     // <= 32, each <= 4 KiB
  map<string, string> metadata = 6;  // <= 64 entries, 32 KiB
}
message HttpResponsePreflightSkip {}
message HttpResponseBlockDelivery {}
message HttpResponsePreflightInspect {
  HttpResponseBodyMode body_mode = 1;              // must be in permitted_body_modes
  repeated HeaderMutation header_mutations = 2;    // <= 64 ops; integrity headers remove-only
}

enum HttpResponseBodyMode {
  HTTP_RESPONSE_BODY_MODE_UNSPECIFIED = 0;
  HTTP_RESPONSE_BODY_MODE_HEADERS_ONLY = 1;
  // Buffer the normalized body as one final unit before committing the head.
  // Input and replacement must fit max_payload_bytes. Capacity failures use
  // whole_body_over_capacity and follow this stage's on_error.
  HTTP_RESPONSE_BODY_MODE_WHOLE_BODY_BYTES = 2;
  // Receive normalized units ending with end_of_stream. Each input is at most
  // min(64 KiB, max_payload_bytes), and each replacement must fit
  // max_payload_bytes. Each result fully accounts for its input unit; V1 does
  // not permit retaining input across units. ... no total response-lifetime deadline.
  HTTP_RESPONSE_BODY_MODE_STREAM_BYTES = 3;
}

message HttpResponseBodyUnit {
  uint64 sequence = 1;            // contiguous, stage-local, starts at 1
  oneof payload { bytes data = 2; }   // empty data present in seq 1 for bodyless-capable
  bool end_of_stream = 3;         // exactly one per normally completed inspection
}
message HttpResponseBodyResult {
  uint64 sequence = 1;            // must match; zero/gaps/dups/regressions fail
  oneof action {                  // exactly one required
    HttpResponseBodyPassThrough pass_through = 2;
    HttpResponseBodyTransform transform = 3;
    HttpResponseBlockDelivery block_delivery = 8;
    HttpResponseBodySkipRemaining skip_remaining = 9;
  }
  string reason = 4;
  string reason_code = 5;         // included in canonical denial only before commitment
  repeated Finding findings = 6;
  map<string, string> metadata = 7;
}
message HttpResponseBodyPassThrough {}
message HttpResponseBodySkipRemaining {
  oneof current { HttpResponseBodyPassThrough pass_through = 1; HttpResponseBodyTransform transform = 2; }
}
message HttpResponseBodyTransform {
  oneof replacement { bytes data = 1; }   // present empty data deletes the unit
}
message HttpResponseTrailers { repeated HttpHeader headers = 1; }
message HttpResponseTrailersResult {
  repeated HeaderMutation trailer_mutations = 1;  // may only write names already present
  string reason = 2; string reason_code = 3;
  repeated Finding findings = 4; map<string, string> metadata = 5;
}
```

Block semantics (lines 234-255): before commitment (preflight or WHOLE_BODY_BYTES) OpenShell
replaces the response with the canonical **403 Forbidden** JSON `error = "middleware_denied"`
plus validated `reason_code`; after commitment (STREAM_BYTES) it aborts downstream delivery
with no error body/trailer. Blocking does not roll back the upstream request.

Session end (lines 402-454):

```proto
enum MiddlewareSessionEndReason {
  MIDDLEWARE_SESSION_END_REASON_UNSPECIFIED = 0;
  MIDDLEWARE_SESSION_END_REASON_NORMAL = 1;
  MIDDLEWARE_SESSION_END_REASON_DOWNSTREAM_DISCONNECT = 2;
  MIDDLEWARE_SESSION_END_REASON_POLICY_RELOAD = 3;
  MIDDLEWARE_SESSION_END_REASON_MIDDLEWARE_DENIAL = 4;
  MIDDLEWARE_SESSION_END_REASON_MIDDLEWARE_FAILURE = 5;
  MIDDLEWARE_SESSION_END_REASON_PROTOCOL_ERROR = 6;
  MIDDLEWARE_SESSION_END_REASON_CANCELLATION = 7;
  MIDDLEWARE_SESSION_END_REASON_UPSTREAM_FAILURE = 8;
  MIDDLEWARE_SESSION_END_REASON_POLICY_DENIAL = 9;
  MIDDLEWARE_SESSION_END_REASON_STAGE_SKIPPED = 10;
  MIDDLEWARE_SESSION_END_REASON_UPSTREAM_DISCONNECT = 11;
}
message MiddlewareSessionEnd {
  MiddlewareSessionEndReason reason = 1;
  MiddlewareSessionProtocolError protocol_error = 2;  // only for PROTOCOL_ERROR
}
message MiddlewareSessionProtocolError {
  oneof domain { WebSocketProtocolError web_socket = 1; MiddlewareExchangeProtocolError middleware_exchange = 2; }
}
message WebSocketProtocolError {}
message MiddlewareExchangeProtocolError {}
```

### 1.7 WebSocket (lines 471-582)

```proto
message WebSocketSessionEvent {
  oneof event {
    WebSocketPreflight preflight = 1;
    WebSocketSessionStart session_start = 2;   // notification, no result
    WebSocketMessage message = 3;
    MiddlewareSessionEnd session_end = 4;      // notification, no result
  }
}
message WebSocketPreflight {
  string session_id = 1;
  SupervisorMiddlewarePhase phase = 2;
  RequestContext context = 3;
  HttpRequestTarget target = 4;        // GET, query always empty
  repeated string requested_subprotocols = 5;
  string middleware_name = 6;
  google.protobuf.Struct config = 7;
}
message WebSocketSessionStart { string selected_subprotocol = 1; }
message WebSocketMessage {
  uint64 sequence = 1;   // session-global, starts at 1, strictly increasing per stage, gaps OK
  oneof payload { string text = 2; bytes binary = 3; }   // <= 4 MiB and binding cap
}
enum WebSocketPreflightAction {
  WEB_SOCKET_PREFLIGHT_ACTION_UNSPECIFIED = 0;
  WEB_SOCKET_PREFLIGHT_ACTION_INSPECT = 1;
  WEB_SOCKET_PREFLIGHT_ACTION_SKIP = 2;    // successful decision, no on_error
  WEB_SOCKET_PREFLIGHT_ACTION_DENY = 3;    // deny upgrade before upstream contact
}
message WebSocketPreflightDecision {
  WebSocketPreflightAction action = 1;
  string reason = 2; string reason_code = 3;   // reason_code may be returned to requester
  repeated Finding findings = 4; map<string, string> metadata = 5;
}
message WebSocketMessageResult {
  uint64 sequence = 1;     // must equal WebSocketMessage.sequence
  Decision decision = 2;
  oneof replacement { string text = 3; bytes binary = 4; }  // must match input variant
  string reason = 5; string reason_code = 6;  // reason_code: OCSF only, never in close frame
  repeated Finding findings = 7; map<string, string> metadata = 8;
}
message WebSocketSessionEventResult {
  oneof result { WebSocketPreflightDecision preflight_decision = 1; WebSocketMessageResult message_result = 2; }
}
```

### 1.8 Platform limits (Rust constants a Go port should mirror)

`crates/openshell-supervisor-middleware/src/lib.rs:293-313`:
`MAX_MIDDLEWARE_PAYLOAD_BYTES = 4 MiB`, `MAX_MIDDLEWARE_CONFIG_BYTES = 64 KiB`,
`MAX_MIDDLEWARE_CONTEXT_BYTES = 4 KiB`, `MAX_MIDDLEWARE_TARGET_BYTES = 32 KiB`,
`MAX_MIDDLEWARE_HEADER_BYTES = 64 KiB`, `MAX_MIDDLEWARE_REASON_BYTES = 4 KiB`,
`MAX_MIDDLEWARE_REASON_CODE_BYTES = 64`, `MAX_MIDDLEWARE_FINDING_BYTES = 4 KiB`,
`MAX_MIDDLEWARE_METADATA_BYTES = 32 KiB`. `headers.rs:12`: `MAX_HEADER_MUTATION_BYTES = 32 KiB`.
`response.rs:45-48`: `MAX_HTTP_RESPONSE_STREAM_UNIT_BYTES = 64 KiB`,
`MAX_HTTP_RESPONSE_RETAINED_BODY_BYTES = 8 MiB`.
`crates/openshell-core/src/middleware.rs:284-311`: `DEFAULT_MIDDLEWARE_TIMEOUT = 500ms`,
`MIN = 10ms`, `MAX = 30s`, `MAX_MIDDLEWARE_PREFLIGHT_TIMEOUT = 1s`,
`MAX_CONCURRENT_MIDDLEWARE_WORK = 32`, `MAX_CONCURRENT_MIDDLEWARE_SESSIONS = 32`,
`MAX_MIDDLEWARE_CONFIGS = 10`, `MAX_MIDDLEWARE_CHAIN_STAGES = 10`,
`MAX_MIDDLEWARE_SELECTOR_PATTERNS = 32`, `MAX_MIDDLEWARE_FINDINGS_PER_STAGE = 32`.

### 1.9 Auth metadata for inbound calls

Header: gRPC metadata key `authorization`, value `Bearer <jwt>`
(`crates/openshell-extension-core/src/auth.rs:52,154`). Token details in section 8.3.
Audience default for middleware: `urn:openshell:extension:middleware:<registration name>`
(`crates/openshell-server/src/config_file.rs:509`). Caller is `caller_kind = "supervisor"`
with `sandbox_id` set for traffic evaluations, `caller_kind = "gateway"` for
Describe/ValidateConfig.

---

## 2. `proto/gateway_interceptor.proto` (153 lines, package `openshell.gateway_interceptor.v1`)

Imports `google/protobuf/struct.proto`, `extension.proto`, `openshell.proto`.

Lines 15-27:

```proto
service GatewayInterceptor {
  rpc Describe(DescribeRequest) returns (InterceptorManifest);
  // only when manifest advertises provider_profiles = true
  rpc SnapshotProviderProfiles(ProviderProfileSnapshotRequest) returns (ProviderProfileSnapshot);
  rpc Evaluate(InterceptorEvaluation) returns (InterceptorResult);
}
message DescribeRequest { openshell.extension.v1.PeerMetadata gateway = 1; }
message ProviderProfileSnapshotRequest {}
```

Phases (lines 36-41; note numbering starts at 2):

```proto
enum GatewayInterceptorPhase {
  GATEWAY_INTERCEPTOR_PHASE_UNSPECIFIED = 0;
  GATEWAY_INTERCEPTOR_PHASE_MODIFY_OPERATION = 2;
  GATEWAY_INTERCEPTOR_PHASE_VALIDATE = 3;
  GATEWAY_INTERCEPTOR_PHASE_POST_COMMIT = 4;
}
```

Evaluation / result (lines 43-95, verbatim):

```proto
message InterceptorEvaluation {
  string interceptor_name = 1;   // Configured interceptor instance name.
  string binding_id = 2;         // Manifest binding id selected for this evaluation.
  string service = 3;            // e.g. "openshell.v1.OpenShell"
  string method = 4;             // e.g. "CreateSandbox"
  map<string, string> principal = 5;   // non-secret caller identity summary
  oneof phase {
    ModifyOperationEvaluation modify_operation = 6;
    ValidateEvaluation validate = 7;
    PostCommitEvaluation post_commit = 8;
  }
}
message ModifyOperationEvaluation { google.protobuf.Struct proposed_operation = 1; }
message ValidateEvaluation {
  google.protobuf.Struct proposed_operation = 1;  // after earlier interceptor modifications
  google.protobuf.Struct current_state = 2;       // optional read-only state (not yet populated)
}
message PostCommitEvaluation { google.protobuf.Struct committed_response = 1; }

message InterceptorResult {
  // False denies the operation before side effects for modify_operation and
  // validate. Post-commit denial is invalid.
  bool allowed = 1;
  string reason = 2;                         // logs + denied gRPC status message
  string status_code = 3;                    // e.g. "PERMISSION_DENIED"
  repeated JsonPatch patches = 4;            // RFC 6902; only valid during modify_operation
  map<string, string> log_annotations = 5;   // non-secret, in gateway logs
}
```

Manifest / bindings / patch (lines 97-153, verbatim):

```proto
message InterceptorManifest {
  string name = 1;
  repeated InterceptorBinding bindings = 2;
  string failure_policy = 3;        // "fail_closed" | "fail_open" default for bindings
  bool provider_profiles = 4;       // implements SnapshotProviderProfiles
  string expected_audience = 5;     // gateway refuses to start unless == configured audience; empty skips
  // Declare protocol 1.0 and list "openshell.gateway-interceptor.contract" in supported_capabilities.
  openshell.extension.v1.PeerMetadata extension = 6;
}
message ProviderProfileSnapshot {
  string revision = 1;
  repeated openshell.v1.ProviderProfile profiles = 2;
}
message InterceptorBinding {
  string id = 1;                              // stable, used in config overrides and audit logs
  InterceptorSelector selector = 2;
  repeated GatewayInterceptorPhase phases = 3;
  // Bindings that include post_commit must resolve to "fail_open"
  string failure_policy = 4;
}
message InterceptorSelector {
  string rpc = 1;       // "openshell.v1.OpenShell/CreateSandbox"; takes precedence
  string service = 2;
  string method = 3;
}
message JsonPatch {
  string op = 1;
  string path = 2;
  google.protobuf.Value value = 3;
  string from = 4;
}
```

### 2.1 Gateway-side semantics you must match

- Interceptable RPC allowlist (`crates/openshell-gateway-interceptors/src/routes.rs:17-43`):
  `CreateSandbox, AttachSandboxProvider, DetachSandboxProvider, DeleteSandbox, CreateSshSession,
  ExposeService, DeleteService, RevokeSshSession, CreateProvider, ImportProviderProfiles,
  UpdateProviderProfiles, UpdateProvider, ConfigureProviderRefresh, RotateProviderCredential,
  DeleteProviderRefresh, DeleteProvider, DeleteProviderProfile, UpdateConfig,
  SubmitPolicyAnalysis, ApproveDraftChunk, RejectDraftChunk, ApproveAllDraftChunks,
  EditDraftChunk, UndoDraftChunk, ClearDraftChunks`. Only `openshell.v1.OpenShell` unary methods.
- `proposed_operation` / `committed_response` are canonical **ProtoJSON (lowerCamelCase)** of the
  request/response message, e.g. keys `workspaceScope`, `expectedResourceVersion`, `settingKey`,
  `settingValue.stringValue`, `mergeOperations`, `proposedChunks`
  (`runtime.rs:1206,1296`; the governance example also tolerates snake_case). Fields with the
  `openshell.options.v1.secret` option are recursively omitted (`proto_json.rs:29`).
- Patches: converted to `{"op","path","from"?,"value"?}` and applied with the `json-patch`
  crate (`runtime.rs:456-483`), so all RFC 6902 ops (`add, remove, replace, move, copy, test`)
  work; the whole patch list is atomic and the result is re-encoded through the protobuf
  schema (`runtime.rs:62-78`). Invalid -> binding failure policy.
- Result contract (`runtime.rs:405-426`): `len(patches) <= max_patches` (default 32);
  patches only in modify_operation; post_commit may neither deny nor patch.
- Deny status: `status_code` name mapped via `grpc_code_from_name` (`runtime.rs:433-454`),
  default `PERMISSION_DENIED`; `reason` becomes the status message.
- `principal` map keys (`crates/openshell-server/src/multiplex.rs:696-752`):
  `kind` in `user|operator|sandbox|peer|anonymous|unknown`; user: `subject, display_name?,
  provider (oidc|...), roles (csv), scopes (csv)`; operator: `subject, provider=mtls,
  certificate_sha256`; sandbox: `sandbox_id, source (bootstrap_jwt|compute_driver),
  trust_domain?`; peer: `replica_id, pod_uid`.
- Defaults (`plan.rs:31-33`): `DEFAULT_TIMEOUT = 500ms`, `DEFAULT_MAX_RESPONSE_BYTES = 1 MiB`,
  `DEFAULT_MAX_PATCHES = 32`.
- Pipeline: `authenticate -> decode and omit secrets -> modify_operation -> validate ->
  gateway handler -> post_commit` (docs/extensibility/gateway-interceptors.mdx:27).

---

## 3. `proto/extension.proto` and negotiation (shared)

Verbatim (34 lines, package `openshell.extension.v1`):

```proto
message ProtocolVersion { uint32 major = 1; uint32 minor = 2; }
message PeerMetadata {
  ProtocolVersion protocol_version = 1;          // contract version, distinct from build
  string implementation_name = 2;                // e.g. "openshell/docker"
  string implementation_version = 3;             // diagnostics only
  repeated string supported_capabilities = 4;    // namespaced
  repeated string required_capabilities = 5;     // opposite peer must advertise
}
```

Negotiation logic `crates/openshell-core/src/extension_protocol.rs`:

- `PROTOCOL_MAJOR = 1`, `PROTOCOL_MINOR = 0` (lines 12-13).
- Family strings (37-49): `compute`, `credentials`, `gateway-interceptor`, `supervisor-middleware`;
  contract capability = `openshell.<family>.contract`, i.e.
  `openshell.supervisor-middleware.contract` and `openshell.gateway-interceptor.contract`.
- Gateway sends (`gateway_metadata`, 119-135): `protocol_version {1,0}`,
  `implementation_name = "openshell/gateway"`, `implementation_version = <gateway version>`,
  `supported_capabilities = [contract]`, `required_capabilities = [contract]`.
- Extension should return (`extension_metadata`, 138-157): same version, its own name/version,
  `supported_capabilities = [contract, ...extra]`, `required_capabilities = [contract]`.
- `negotiate` (167-278): fails on missing metadata, missing protocol_version, **major mismatch**
  (minor skew OK), empty/>128-byte/control-char name or version, >128 capabilities,
  invalid or duplicate capability strings, any gateway-required capability missing from the
  extension's supported list, or any extension-required capability missing from the gateway's.
- `valid_capability` (357+): non-empty, <=128 bytes, starts with `openshell.`, >=3 dot-separated
  non-empty lowercase segments.
- Extensions should validate the gateway's metadata in `Describe` and return
  `FAILED_PRECONDITION` on mismatch (both examples do this via `validate_gateway_metadata`).

---

## 4. `examples/supervisor-middleware-content-guard`

- Language: **Rust** (tonic 0.14, prost-types 0.14, depends on `openshell-core` path crate).
  Files: `Cargo.toml`, `src/main.rs` (1055 lines incl. tests), `policy.yaml`, `README.md`,
  `smoke.sh`, `upstream.py` (test fixture HTTP server on port 18081). **No Dockerfile, no Helm.**
- Constants (`src/main.rs:37-40`): `MANIFEST_NAME = "example/content-guard-service"`,
  `PHASE = PreCredentials`, `MAX_PAYLOAD_BYTES = 256 * 1024`, `DEFAULT_REPLACEMENT = "[REDACTED]"`.
- CLI: `--bind` default `127.0.0.1:50051`, plaintext gRPC (lines 42-48, 643-650).
- `describe` (231-274): returns three bindings (HttpRequest/PreCredentials,
  WebsocketMessage/PreCredentials, HttpResponse/PreReturn), each `max_payload_bytes=262144`,
  `request_timeout: None`, `expected_audience: ""`, `extension: extension_metadata(SupervisorMiddleware, MANIFEST_NAME, VERSION, [])`;
  then calls `validate_gateway_metadata(...)` on `request.gateway` and maps errors to
  `Status::failed_precondition`.
- `validate_config` (276-292): parses `config` Struct via `GuardConfig::parse` (63-115):
  rejects unknown keys; `mode` in {`redact`(default),`deny`}; `terms` non-empty list of
  non-empty strings (dedup); `replacement` string, invalid with `deny`.
- `evaluate_http_request` (294-305): validates phase == PRE_CREDENTIALS, parses config,
  requires UTF-8 body (else INVALID_ARGUMENT), returns `HttpRequestResult` with
  `decision`, `has_body`+`body` replacement in redact mode, `reason_code = "content_match"`
  and `reason = "payload matched configured content"` in deny mode, one `Finding{type:
  "content_guard.match", label: "configured content matched", count, confidence:"high",
  severity:"medium"}` and metadata `match_count`, `matched_term_count`, `mode` (488-531).
- WebSocket stream (131-225): state machine preflight -> session_start -> messages ->
  session_end; preflight returns `Inspect`; messages must be `text`, length <= 256 KiB,
  sequence strictly increasing; non-matching lifecycle -> FAILED_PRECONDITION.
- Response stream (315-453): preflight requires `WHOLE_BODY_BYTES` in `permitted_body_modes`
  (else FAILED_PRECONDITION -> middleware failure -> `on_error`), returns `Inspect{body_mode:
  WholeBodyBytes}`; body must be `sequence == 1 && end_of_stream`; emits `BlockDelivery`,
  `Transform{data}` or `PassThrough`; trailers -> empty `HttpResponseTrailersResult`.
- **JWT authentication: the example does NOT verify any JWT.** It relies on the registration's
  `allow_insecure_transport = true` and plaintext `http://`. A production Go middleware must
  implement verification per section 8.3.
- Gateway registration snippet (README.md:63-70, verbatim):

```toml
[[openshell.supervisor.middleware]]
name = "content-guard-example"
grpc_endpoint = "http://host.openshell.internal:50051"
allow_insecure_transport = true
max_payload_bytes = 262144
timeout = "500ms"
```

- Policy (`policy.yaml`, verbatim):

```yaml
version: 1

network_middlewares:
  prototype-content-guard:
    name: Prototype content guard
    middleware: content-guard-example
    order: 10
    config:
      mode: redact
      terms:
        - prototype-secret
        - internal-only
      replacement: "[FILTERED]"
    on_error: fail_closed
    endpoints:
      include:
        - httpbin.org
        - host.openshell.internal

network_policies:
  httpbin:
    name: httpbin
    endpoints:
      - host: httpbin.org
        port: 443
        protocol: rest
        rules:
          - allow:
              method: POST
              path: /anything
    binaries:
      - path: /usr/bin/curl
  httpbingo:
    name: httpbingo
    endpoints:
      - host: httpbingo.org
        port: 443
        protocol: rest
        rules:
          - allow:
              method: POST
              path: /anything
    binaries:
      - path: /usr/bin/curl
  guard-responses:
    name: Guard responses
    endpoints:
      - host: host.openshell.internal
        port: 18081
        protocol: rest
        rules:
          - allow:
              method: GET
              path: /clean
          - allow:
              method: GET
              path: /sensitive
    binaries:
      - path: /usr/bin/curl
```

- Policy attaches by the **registration `name`** (`content-guard-example`), not the manifest
  name; map key `prototype-content-guard` is the stable policy-local identity; `order` must
  be unique within a policy (README.md:76-78).

---

## 5. `examples/governance-interceptor`

- Language: **Rust** (tonic 0.14, prost-reflect, jsonwebtoken 10 EdDSA, rcgen; path deps on
  `openshell-core`, `openshell-policy`, `openshell-providers`). Files: `src/main.rs` (1435),
  `src/policy_hash.rs`, `src/proto_json.rs`, `src/smoke_client.rs`, `src/tests.rs`,
  `policy.yaml`, `profiles/{github,slack}.yaml`, `smoke.sh`. No Dockerfile/Helm.
- CLI (README.md:30-36): `--listen 127.0.0.1:18081 --policy policy.yaml --profiles profiles
  --gateway-endpoint http://127.0.0.1:8080`.
- Manifest (`main.rs:294-347`): `name = "provider-governance"`, `failure_policy = "fail_closed"`,
  `provider_profiles = true`, `expected_audience = ""`, `extension = extension_metadata(GatewayInterceptor,
  "openshell/provider-governance", VERSION, [])`; bindings built by
  `binding(id, method, phases)` (590-600) with `selector.rpc = "openshell.v1.OpenShell/<method>"`
  and per-binding `failure_policy = "fail_closed"`:
  `govern-create-sandbox` (CreateSandbox: ModifyOperation+Validate), `govern-create-provider`,
  `govern-update-config`, `govern-submit-policy-analysis`, `govern-import-provider-profiles`,
  `govern-update-provider-profiles`, `govern-delete-provider-profile` (all Validate).
- `describe` (556-569): validates gateway metadata -> FAILED_PRECONDITION on failure.
- `evaluate_inner` (349-402): picks `proposed_operation` (or `committed_response`) Struct,
  converts to serde_json, dispatches on `(method, phase)`; unmatched -> `allow()`.
- **CreateSandbox modify_operation** (`patch_create_sandbox`, 405-442): patches
  `add /spec/policy <policy JSON>` (or `add /spec {"policy": ...}` when `spec` missing), then
  `add /annotations/openshell.nvidia.com~1policy-signature <jwt>` (or `add /annotations {...}`),
  using RFC 6901 escaping (`json_pointer_escape`, 1054-1056); adds log annotations
  `correlation_id`, `policy_hash`, `policy_signature_kid`.
- **CreateSandbox validate** (633-663): requires `/spec/policy`, the signature annotation,
  verifies EdDSA JWT over canonical `sha256:v2:<hex>` policy hash, requires exact match with
  baseline, and `/spec/providers` only from vended profile IDs; else `deny(...)`.
- **UpdateConfig validate** (684-714): denies if `settingKey == "proposal_approval_mode"` and
  `settingValue.stringValue == "auto"` (`requests_auto_proposal_approval`, 716-735, both
  sandbox and global scope); for non-global updates with `policy`, requires annotations
  `openshell.nvidia.com/policy-signature`, `/policy-hash`, `/policy-signature-kid` matching the
  current baseline and a valid signature (757-795); non-global `mergeOperations` -> deny.
- **SubmitPolicyAnalysis validate** (737-755): requires `principal["kind"] == "sandbox"`;
  denies when `proposedChunks` is a non-empty array (blocks sandbox-authored proposals and
  therefore the auto-approval path); telemetry-only requests allowed.
- `allow()`/`deny()` helpers (613-631): deny uses `status_code = "PERMISSION_DENIED"`.
- **Routes**: this example does not read the gateway route index; the gateway owns it
  (`crates/openshell-gateway-interceptors/src/routes.rs`). Bindings are authorized per the TOML
  `binding_policy = "allowlist"`.
- Policy propagation (1231-1303): with `--gateway-endpoint`, uses `OpenShellClient` to
  `list_sandboxes(ListSandboxesRequest{page_size:100, workspace_scope: all_workspaces_selector()})`
  and for `Ready|Provisioning` sandboxes calls `update_config(UpdateConfigRequest{sandbox: name,
  workspace_scope: workspace_selector("default"), policy, annotations, expected_resource_version})`.
- Registration TOML (README.md:94-137, verbatim):

```toml
[openshell.gateway]
provider_profile_sources = [
  { type = "interceptor", name = "provider-governance" },
]

[[openshell.gateway.interceptors]]
name               = "provider-governance"
grpc_endpoint      = "http://127.0.0.1:18081"
order              = 10
failure_policy     = "fail_closed"
binding_policy     = "allowlist"
timeout            = "500ms"
max_response_bytes = 1048576
max_patches        = 32

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/CreateSandbox"
phases = ["modify_operation", "validate"]

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/CreateProvider"
phases = ["validate"]

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/UpdateConfig"
phases = ["validate"]

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/SubmitPolicyAnalysis"
phases = ["validate"]

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/ImportProviderProfiles"
phases = ["validate"]

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/UpdateProviderProfiles"
phases = ["validate"]

[[openshell.gateway.interceptors.bindings]]
rpc    = "openshell.v1.OpenShell/DeleteProviderProfile"
phases = ["validate"]
```

(Note: this snippet omits `allow_insecure_transport = true`; with an `http://` endpoint and
JWT signing configured the gateway would require it. The smoke script runs a local gateway.)

- `policy.yaml` (verbatim):

```yaml
version: 1

filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /proc, /dev/urandom, /app, /etc, /var/log]
  read_write: [/sandbox, /tmp, /dev/null]

landlock:
  compatibility: best_effort

network_policies:
  my_api:
    name: my-api
    endpoints:
      - host: api-1.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: full
    binaries:
      - path: /usr/bin/curl
```

---

## 6. Proposals / drafts: `examples/policy-advisor`, `examples/agent-driven-policy-management`, Go SDK

### 6.1 Flow

- policy-advisor (`README.md:14-30`): denial -> `DenialAggregator` flush (~10 s, env
  `OPENSHELL_DENIAL_FLUSH_INTERVAL_SECS`) -> sandbox-side mechanistic mapper builds
  `PolicyChunk{proposed NetworkPolicyRule, confidence, rationale}` per (host,port,binary) ->
  `SubmitPolicyAnalysis` -> pending chunk in draft inbox -> approve in TUI (`r` panel, `a`
  approve, `A` approve all) or CLI.
- CLI (README.md:143-146):
  `openshell rule get <sandbox>` (list), `openshell rule approve <sandbox> --chunk-id ID`,
  `openshell rule approve-all <sandbox>`; agent demo adds
  `openshell rule reject <sandbox> --chunk-id ID --reason "..."` and
  `openshell rule get <sandbox> --status pending` (`demo.sh:490-498`).
- agent-driven (`README.md:8-26`): agent posts to `http://policy.local/v1/proposals` inside the
  sandbox, blocks on `GET /v1/proposals/{chunk_id}/wait?timeout=300`, developer approves; the
  gateway runs the prover and stores `validation_result`. Requires global setting
  `openshell settings set --global --key agent_policy_proposals_enabled --value true --yes`
  (`demo.sh:614-616`).
- Settings keys (`crates/openshell-core/src/settings.rs:85,100,107`):
  `agent_policy_proposals_enabled` (Bool, default false) and `proposal_approval_mode`
  (String, allowed `["manual","auto"]`, default manual; `auto` approves proposals whose prover
  delta is empty; gateway (global) scope wins over sandbox scope).

### 6.2 Go SDK

- Module `github.com/NVIDIA/OpenShell/sdk/go`, Go `1.25.13`, deps `google.golang.org/grpc v1.83.2`,
  `google.golang.org/protobuf v1.36.11`, `github.com/coder/websocket`, `golang.org/x/oauth2`
  (`sdk/go/go.mod`).
- High-level client: `import v1 "github.com/NVIDIA/OpenShell/sdk/go/openshell/v1"`.
  `v1.NewClient(v1.Config{Address: "host:443", Auth: v1.StaticToken("tok"), TLS: &v1.TLSConfig{...}})`
  (`client.go:70-116`; `types/config.go:9-16` fields `Address, TLS, Auth, Timeout, RetryPolicy,
  Logger`). Auth helpers: `v1.NoAuth()` (`auth.go:19`), `v1.StaticToken(token)` (`auth.go:36`),
  `v1.RefreshableToken(oauth2.TokenSource, ...)` (`auth_refresh.go:158`).
- Sub-clients (`client.go:118-157`): `Sandboxes()`, `Providers()`, `Services()`, `Exec()`,
  `Files()`, `Health()`, `SSH()`, `TCP()`, `Config()`, `Policy()`, `Workspaces()`.
- `PolicyInterface` (`policy.go:106-118`):
  `GetDraft(ctx, workspace, sandboxName, opts ...GetDraftOption) (*DraftPolicy, error)` with
  `v1.WithStatusFilter(...)`; `ApproveDraftChunk(ctx, workspace, sandboxName, chunkID, reviewToken
  string) (*ApproveResult, error)`; `RejectDraftChunk(ctx, ws, sb, chunkID, reason) error`;
  `ApproveAllDraftChunks(ctx, ws, sb, opts...)` with `WithDraftApprovals([]DraftChunkApproval{ChunkID,
  ReviewToken})`, `WithIncludeSecurityFlagged`; `EditDraftChunk`, `UndoDraftChunk`,
  `ClearDraftChunks`, `GetDraftHistory`, `GetStatus`, `List/ListAll` revisions.
  Implementation wraps `pb.GetDraftPolicyRequest{Sandbox, WorkspaceScope, StatusFilter}` and
  `pb.ApproveDraftChunkRequest{Sandbox, WorkspaceScope, ChunkId, ReviewToken}` (`policy_client.go:24-45`).
  `PolicyChunk` fields (`types/policy.go:47-93`): `ID, Status ("pending"|"approved"|"rejected"),
  RuleName, ProposedRule *NetworkPolicyRule, Rationale, SecurityNotes, Confidence, Binary,
  ValidationResult, RejectionReason, ReviewToken, CurrentEffectivePolicyHash,
  CandidateEffectivePolicyHash, ...`. The `ReviewToken` from `GetDraft` must be passed to
  `ApproveDraftChunk`.
- `ConfigInterface` (`config.go:63-67`): `GetSandbox(ctx, workspace, sandboxName)`,
  `GetGateway(ctx)`, `Update(ctx, workspace, *ConfigUpdate) (*ConfigUpdateResult, error)` where
  `ConfigUpdate{Name, Policy *SandboxPolicy, SettingKey, SettingValue *SettingValue, DeleteSetting,
  Global, MergeOperations, ExpectedResourceVersion, Annotations}` (`types/setting.go:88-107`).
  Example: `client.Config().Update(ctx, "", &v1.ConfigUpdate{Global: true, SettingKey:
  "proposal_approval_mode", SettingValue: &v1.SettingValue{...String "manual"}})`.
- `SandboxInterface` (`sandbox.go:73-93`): `List(workspace, opts ...ListOptions) (*Pager[*Sandbox],
  error)`, `ListAll(ctx, workspace, opts...) ([]*Sandbox, error)`, `Get`, `Create`, `WaitReady`,
  `Watch`, etc. Pager usage in `sdk/go/README.md:73-92`.
- Raw gRPC (what the governance example does in Rust): `pb "github.com/NVIDIA/OpenShell/sdk/go/proto/openshellv1"`,
  `pb.NewOpenShellClient(conn)`, then `ListSandboxes(&pb.ListSandboxesRequest{PageSize,
  PageToken, LabelSelector, WorkspaceScope})`, `UpdateConfig(&pb.UpdateConfigRequest{Sandbox,
  WorkspaceScope, Policy, Annotations, ExpectedResourceVersion, SettingKey, SettingValue,
  DeleteSetting, Global, MergeOperations, RequestId})` (`proto/openshell.proto:2752-2793`),
  `GetDraftPolicy`, `ApproveDraftChunk`.

---

## 7. Sandbox policy schema (`proto/sandbox.proto`, package `openshell.sandbox.v1`)

Lines 21-96 verbatim (trimmed comments kept where load-bearing):

```proto
message SandboxPolicy {
  uint32 version = 1;
  FilesystemPolicy filesystem = 2;
  LandlockPolicy landlock = 3;
  ProcessPolicy process = 4;
  // Network access policies keyed by name (e.g. "claude_code", "gitlab").
  map<string, NetworkPolicyRule> network_policies = 5;
  // Reusable supervisor middleware configs for network egress, keyed by their
  // policy-local names. At most 10 configs are accepted, and at most 10 stages
  // can be selected per request.
  map<string, NetworkMiddlewareConfig> network_middlewares = 6;
}
message FilesystemPolicy { bool include_workdir = 1; repeated string read_only = 2; repeated string read_write = 3; }
message LandlockPolicy { string compatibility = 1; }   // "best_effort", "hard_requirement"
message ProcessPolicy { string run_as_user = 1; string run_as_group = 2; }
message NetworkPolicyRule {
  string name = 1;
  repeated NetworkEndpoint endpoints = 2;
  repeated NetworkBinary binaries = 3;
}
message NetworkMiddlewareConfig {
  string name = 1;
  // Built-in middleware name or operator-owned registration name.
  string middleware = 2;
  google.protobuf.Struct config = 3;
  // Failure behavior: "fail_closed" (default) or "fail_open".
  string on_error = 4;
  MiddlewareEndpointSelector endpoints = 5;
  // Execution order. Values must be unique within a policy; lower values run first.
  int32 order = 6;
}
message MiddlewareEndpointSelector {
  // Exact host or DNS glob patterns ... Include and exclude accept at most 32 combined patterns.
  repeated string include = 1;
  // Exclusions take precedence over inclusions.
  repeated string exclude = 2;
}
```

`NetworkEndpoint` (140-237) key fields: `host` (glob: `*.example.com` one label,
`**.example.com` multi), `port`/`ports`, `protocol` (`tcp`/"" L4; `rest, websocket, graphql, sql,
json-rpc, mcp` L7), `NetworkTlsMode tls` (UNSPECIFIED auto-terminate; SKIP relay uninspected),
`NetworkEnforcementMode enforcement` (UNSPECIFIED=audit default, ENFORCE=1, AUDIT=2),
`NetworkAccessPreset access` (read-only / read-write / full) XOR `rules` (L7Rule{allow: L7Allow}),
`deny_rules`, `allowed_ips`, `path`, `allow_encoded_slash`, credential flags
(`credential_binding`, `allow_uninspected_credentials`, `provider_credentialed`,
`token_grant_owner`), `advisor_proposed` marker (206), `mcp` options.
`NetworkBinary { string path = 1; }` (352).
`L7Allow` (318-341): `method, path, command, query, operation_type, operation_name, fields, params`.

Enforcement enum verbatim (118-126):

```proto
enum NetworkEnforcementMode {
  NETWORK_ENFORCEMENT_MODE_UNSPECIFIED = 0;  // log violations and allow (default)
  NETWORK_ENFORCEMENT_MODE_ENFORCE = 1;
  NETWORK_ENFORCEMENT_MODE_AUDIT = 2;
}
```

Middleware denials stay enforced even with `enforcement: audit`, and `fail_closed` entries
cannot select a `tls: skip` endpoint (configure.mdx "Choose Failure Behavior").

`SupervisorMiddlewareService` (456-481) is what the gateway ships to supervisors in
`GetSandboxConfigResponse.supervisor_middleware_services` (430): `name, grpc_endpoint,
max_payload_bytes, request_timeout (field 104), tls_ca_cert_pem, audience,
allow_insecure_transport`. `GetSandboxConfigResponse.extension_authentication_enabled` (441)
tells supervisors whether to request extension tokens.

YAML policy keys seen in examples: `version`, `filesystem_policy`, `landlock`,
`network_policies`, `network_middlewares`.

---

## 8. Gateway config parsing

### 8.1 `[[openshell.supervisor.middleware]]`

Crate `openshell-server`, `crates/openshell-server/src/config_file.rs:429-465`:

```rust
pub struct SupervisorFileSection { pub middleware: Vec<MiddlewareServiceFileConfig> }  // [openshell.supervisor]
#[serde(deny_unknown_fields)]
pub struct MiddlewareServiceFileConfig {
    pub name: String,                         // required; "openshell/" prefix reserved
    pub grpc_endpoint: String,                // http:// or https:// (no unix://)
    pub tls_ca_cert_path: Option<PathBuf>,    // PEM bundle, sanitized (certs only)
    pub audience: Option<String>,             // default "urn:openshell:extension:middleware:<name>"
    pub allow_insecure_transport: bool,       // default false
    #[serde(alias = "max_body_bytes")] pub max_payload_bytes: u64,  // required, <= 4 MiB
    pub timeout: Option<String>,              // "<int>ms"|"<int>s", 10ms..30s, default 500ms
}
```

Converted to proto `SupervisorMiddlewareService` by `TryFrom` (467-514); audience default at
line 509; timeout parsed by `openshell_core::middleware::parse_middleware_timeout`.

### 8.2 `[[openshell.gateway.interceptors]]`

Parsed into `GatewayFileSection.interceptors: Vec<GatewayInterceptorConfig>`
(`config_file.rs:182`), struct in `crates/openshell-core/src/config.rs:455-516`:

```rust
#[serde(deny_unknown_fields)]
pub struct GatewayInterceptorConfig {
    pub name: String,
    pub grpc_endpoint: String,                     // http://, https://, unix://
    pub tls_ca_cert_path: Option<PathBuf>,
    pub audience: Option<String>,                  // default "urn:openshell:extension:interceptor:<name>"
    pub allow_insecure_transport: bool,            // default false
    pub order: i32,                                // default 0, lower first
    pub failure_policy: Option<GatewayInterceptorFailurePolicy>,  // fail_closed | fail_open
    pub timeout: Option<String>,                   // default 500ms
    pub max_response_bytes: Option<usize>,         // default 1_048_576
    pub max_patches: Option<usize>,                // default 32
    pub binding_policy: GatewayInterceptorBindingPolicy,  // dynamic (default, warns) | allowlist | exact
    pub bindings: Vec<GatewayInterceptorBindingOverride>,
}
pub struct GatewayInterceptorBindingOverride {   // [[openshell.gateway.interceptors.bindings]]
    pub id: Option<String>, pub rpc: Option<String>, pub service: Option<String>, pub method: Option<String>,
    pub phases: Option<Vec<GatewayInterceptorPhaseConfig>>,  // modify_operation | validate | post_commit
    pub disabled: bool,
    pub failure_policy: Option<GatewayInterceptorFailurePolicy>,
}
```

Also `[openshell.gateway] provider_profile_sources = [{type="user"}, {type="interceptor", name="..."}]`
(`config.rs:535-547`).

### 8.3 Extension JWT signing / verification

Config `[openshell.gateway.gateway_jwt]` -> `GatewayJwtConfig` (`config.rs:846-862`):
`signing_key_path` (Ed25519 PKCS#8 PEM), `public_key_path` (SPKI PEM), `kid_path`,
`gateway_id` (default `"openshell"`), `ttl_secs` (Option<NonZeroU64>; extension-token TTL
default 15 min when omitted, `token_ttl()` 865-869; max 1 h `MAX_EXTENSION_TOKEN_TTL`,
`crates/openshell-extension-core/src/jwt.rs:12`). Local discovery of `jwt/signing.pem`,
`jwt/public.pem`, `jwt/kid` under `OPENSHELL_LOCAL_TLS_DIR` or state dir `tls/`
(docs configuration.mdx:331). `openshell-gateway generate-certs --output-dir <dir>` creates them.

Token shape (`crates/openshell-extension-core/src/jwt.rs:21-46`,
`crates/openshell-server/src/auth/sandbox_jwt.rs:307-425`):

- Header: `alg = EdDSA`, `kid = <kid file>`, `typ = "openshell-ext+jwt"` (`EXTENSION_JWT_TYP`).
- Claims: `iss = "openshell-gateway:<gateway_id>"`, `aud = <exact configured audience>`,
  `sub` (= iss for gateway calls; `spiffe://...<sandbox_id>` shaped for supervisor calls),
  `iat`, `exp`, `jti` (uuid), `caller_kind` in `"gateway" | "supervisor"`,
  `sandbox_id` (present only when caller_kind == supervisor).
- Transport: gRPC metadata `authorization: Bearer <token>`.
- Verification keys: gateway serves `GET /.well-known/jwks.json` (OKP/Ed25519/EdDSA JWK with
  `kid`) and `GET /.well-known/openid-configuration` (`issuer`, `jwks_uri`,
  `id_token_signing_alg_values_supported: ["EdDSA"]`) on its HTTP listener
  (`crates/openshell-server/src/auth/http.rs:58-66,116-157`). Docs guidance
  (`docs/extensibility/overview.mdx` "Authenticating Extensions"): pin EdDSA, check `typ`,
  signature, `exp`, exact `aud`, `iss`, `caller_kind`/`sandbox_id`; tokens are reused until
  rotation so do not reject repeated `jti`; services must be `https://` unless
  `allow_insecure_transport = true`.
- `expected_audience` in the manifest lets the gateway cross-check the configured audience at startup.

### 8.4 Settings keys

`crates/openshell-core/src/settings.rs:113-143` registry: `ocsf_json_enabled` (Bool),
`ocsf_schema_version` (String: "", "1.1", "1.3"), `agent_policy_proposals_enabled` (Bool),
`proposal_approval_mode` (String: manual|auto). Set via `openshell settings set [--global|<sandbox>]
--key K --value V [--yes]`, read via `openshell settings get --global --json`, or
`UpdateConfigRequest{setting_key, setting_value, global}` / `ConfigUpdate` in the Go SDK.

---

## 9. Packaging and distribution

- **Sandbox images**: no built-in catalog. `openshell sandbox create --from <oci-ref|rootfs.tar>`;
  default image `nvcr.io/nvidia/base/ubuntu:24.04`; "Bare catalog names are no longer expanded"
  (`docs/how-it-works/sandboxes/overview.mdx:179-212`). Driver config `default_image`,
  `supervisor_image`, `image_pull_policy` (`crates/openshell-driver-docker/src/lib.rs:172-208`;
  Helm `sandbox.image.*`, `supervisor.image.*`, `sandboxRuntime.image.*`, registry
  `ghcr.io/nvidia`, repos `openshell/gateway`, `openshell/sandbox`, `openshell/supervisor`,
  `deploy/helm/openshell/values.yaml:10-78`). Workload templates store image + resources
  (`docs/how-it-works/sandboxes/templates.mdx`).
- **BYOC** (`examples/bring-your-own-container`): `Dockerfile` based on `python:3.13-slim`,
  installs `curl iproute2 nftables` (netns + bypass detection), non-root uid 1500 `app`,
  `/sandbox` workdir; the image `CMD` is replaced by the supervisor, so the start command is
  passed after `--`: `openshell sandbox create --from openshell-byoc:latest --forward 8080 --
  python /sandbox/app.py`.
- **Provider profile "catalog"** (`providers/*.yaml`, `providers/README.md`): reviewable examples,
  not compiled in; import with `openshell provider profile import -f providers/github.yaml --global`
  or `--from providers --global`; schema in `docs/how-it-works/providers/profiles.mdx`. An
  interceptor can vend profiles via `SnapshotProviderProfiles` (section 2) and become the
  authoritative catalog through `provider_profile_sources`.
- **Helm** (`deploy/helm/openshell`): gateway TOML is rendered from `gatewayConfig:` values
  (`templates/_toml.tpl:97-120`; top-level lists become arrays of tables), so
  `[[openshell.supervisor.middleware]]` / `[[openshell.gateway.interceptors]]` go under
  `gatewayConfig.openshell.supervisor.middleware` / `gatewayConfig.openshell.gateway.interceptors`
  as YAML lists. JWT: `server.sandboxJwt.{signingSecretName, gatewayId, ttlSecs (3600),
  k8sSaTokenTtlSecs, secretDefaultMode}` (values.yaml:536-560); certgen hook writes
  `signing.pem`, `public.pem`, `kid`. OCSF: `server.ocsfLog.{enabled, path, schemaVersion,
  rotation, maxFiles, queueCapacity, queueMaxBytes}` (values.yaml:332-345).
  **There is no `supervisor.sandboxRuntime.networkPolicyEnforced` value**; the only key under
  `supervisor.sandboxRuntime` is `boundaryPort: 5500` (values.yaml:72-74). Network policy
  enforcement is a per-endpoint policy field (`enforcement: enforce|audit`), and
  `networkPolicy.enabled` (K8s NetworkPolicy for SSH ingress) is unrelated.
- **OCSF export**: gateway `[openshell.gateway.ocsf_log]` -> `OcsfLogConfig{path, schema_version,
  rotation (daily|never), max_files, queue_capacity, queue_max_bytes}`
  (`crates/openshell-server/src/config_file.rs:236-257`); sandbox-side setting
  `ocsf_json_enabled` writes JSONL to `/var/log/openshell-ocsf*.jsonl` and stderr
  (`docs/observability/ocsf-json-export.mdx`). Middleware decisions are logged with the
  registration name and validated `reason_code`/finding labels, never free-form `reason`.
- **Third-party extension distribution**: not provided by OpenShell. RFC 0009 appendix
  `rfc/0009-supervisor-middleware/appendices/deployment-options.md`: V1 supports in-process
  built-ins plus "externally managed service endpoints"; OpenShell "does not package, deploy,
  or manage the service lifecycle". Future options listed: middleware inside its own sandbox
  (blocked on sandbox-to-sandbox comms, issue #1049), WASM modules, OpenShell-managed sidecar.
  `docs/extensibility/overview.mdx` transport table: interceptors over TCP http(s) or
  `unix://`; middleware over TCP http(s) only (must be reachable from gateway and supervisors).
  Practical distribution = ship a container image + sample TOML registration + sample policy;
  operator restarts the gateway after registration (static). `openshell gateway info` shows
  negotiated extensions.

---

## 10. Go proto generation

- `buf.yaml` (root): v2, modules `proto` and `crates/openshell-server/proto`; lint STANDARD with
  exceptions; breaking FILE.
- `sdk/go/buf.gen.yaml`: input `proto/openshell.proto` only, `include_imports: true`, plugins
  `protoc-gen-go` and `protoc-gen-go-grpc` with `module=github.com/NVIDIA/OpenShell/sdk/go` and
  `M` mappings:
  `openshell.proto -> github.com/NVIDIA/OpenShell/sdk/go/proto/openshellv1`,
  `datamodel.proto -> .../proto/datamodelv1`, `sandbox.proto -> .../proto/sandboxv1`,
  `options.proto -> .../proto/optionsv1`.
- Generated files present: `sdk/go/proto/openshellv1/{openshell.pb.go, openshell_grpc.pb.go}`,
  `sdk/go/proto/datamodelv1/datamodel.pb.go`, `sdk/go/proto/sandboxv1/sandbox.pb.go`,
  `sdk/go/proto/optionsv1/options.pb.go`. Go package names: `openshellv1`, `sandboxv1`, etc.
- **Not generated for Go**: `supervisor_middleware.proto`, `gateway_interceptor.proto`,
  `extension.proto`, `pagination.proto`, `compute_driver.proto`, `credential_driver.proto`.
  A Go extension must generate them itself, e.g. extend `sdk/go/buf.gen.yaml` inputs with
  `proto/supervisor_middleware.proto`, `proto/gateway_interceptor.proto` and add
  `Msupervisor_middleware.proto=<yourmod>/proto/middlewarev1`,
  `Mgateway_interceptor.proto=<yourmod>/proto/gatewayinterceptorv1`,
  `Mextension.proto=<yourmod>/proto/extensionv1`, keeping the existing `M` entries so
  `gateway_interceptor.proto`'s import of `openshell.proto` (for `ProviderProfile`) resolves to
  `github.com/NVIDIA/OpenShell/sdk/go/proto/openshellv1`. Because no `go_package` options exist,
  the `M` flags are mandatory. protoc-gen-go v1.36.11 was used for the shipped stubs.
- TypeScript codegen lives in `sdk/typescript/buf.gen.yaml`; Rust uses prost/tonic via
  `openshell-core` (`openshell_core::proto::middleware::v1::*`, `openshell_core::FILE_DESCRIPTOR_SET`).

---

## Summary: 10 facts for the Go implementation

1. Implement two gRPC services for middleware on one listener: `openshell.middleware.v1.SupervisorMiddleware` (Describe, ValidateConfig, EvaluateHttpRequest, bidi EvaluateWebSocketSession) and `openshell.middleware.v1.HttpResponsePreReturn` (bidi Evaluate); interceptors implement `openshell.gateway_interceptor.v1.GatewayInterceptor` (Describe, Evaluate, optional SnapshotProviderProfiles).
2. `Describe` must return `extension: PeerMetadata{protocol_version 1.0, implementation_name, implementation_version, supported_capabilities:[contract], required_capabilities:[contract]}` with contract `openshell.supervisor-middleware.contract` or `openshell.gateway-interceptor.contract`; validate the gateway's PeerMetadata (same major, capabilities) and fail with FAILED_PRECONDITION otherwise.
3. Middleware bindings are (operation, phase) pairs, one each max; V1 = HTTP_REQUEST/PRE_CREDENTIALS, HTTP_RESPONSE/PRE_RETURN, WEBSOCKET_MESSAGE/PRE_CREDENTIALS; `max_payload_bytes` required, `request_timeout` 10ms-30s may only shorten the operator timeout (default 500ms).
4. Hard limits to enforce in results: body <= 4 MiB, config 64 KiB, reason 4 KiB (never shown), `reason_code` <= 64 bytes `^[a-z][a-z0-9_]*$` (may be shown to sandbox), <= 32 findings x 4 KiB, metadata <= 64 entries/32 KiB, header mutations <= 64 ops/32 KiB data; stream body units <= min(64 KiB, max_payload_bytes), sequences strictly checked.
5. Response inspection: honor `permitted_body_modes`; HEADERS_ONLY always allowed; WHOLE_BODY_BYTES gives one unit (seq 1, end_of_stream) then trailers; STREAM_BYTES is lockstep per unit with no cross-unit retention; `block_delivery` yields canonical 403 `middleware_denied` pre-commit or abort post-commit.
6. Auth: incoming calls carry `authorization: Bearer <JWT>`; verify EdDSA (Ed25519) with `typ=openshell-ext+jwt`, `iss=openshell-gateway:<gateway_id>`, exact `aud` (default `urn:openshell:extension:middleware:<name>` / `urn:openshell:extension:interceptor:<name>`), `exp`, `caller_kind` (gateway|supervisor) and `sandbox_id`; fetch keys from the gateway's `/.well-known/openid-configuration` -> `/.well-known/jwks.json`; do not reject repeated `jti`. Development only: `allow_insecure_transport = true` with `http://`.
7. Interceptor evaluations give ProtoJSON (lowerCamelCase, secrets stripped) in `proposed_operation`; return RFC 6902 patches only in `modify_operation` (atomic, <= `max_patches` default 32, re-validated against the protobuf schema), allow/deny in `validate`, observe-only in `post_commit` (must be fail_open). Deny with `allowed=false`, `status_code` name (default PERMISSION_DENIED), `reason`.
8. Only allowlisted unary `openshell.v1.OpenShell` RPCs are interceptable (CreateSandbox, UpdateConfig, SubmitPolicyAnalysis, draft-chunk RPCs, provider/profile RPCs, etc.); use `binding_policy = "allowlist"`/`"exact"` in TOML; block auto-approval by denying `UpdateConfig` with `settingKey == "proposal_approval_mode"` and `settingValue.stringValue == "auto"`, and sandbox `SubmitPolicyAnalysis` with non-empty `proposedChunks`.
9. Policies attach middleware under `network_middlewares.<key>: {middleware: <registration name>, config: {...}, on_error: fail_closed|fail_open, order: <unique int>, endpoints: {include: [...], exclude: [...]}}` (<= 10 configs, <= 32 selector patterns); the gateway calls `ValidateConfig` on every policy write and `Describe` at startup, and ships registrations to supervisors in `GetSandboxConfigResponse.supervisor_middleware_services`.
10. Go module `github.com/NVIDIA/OpenShell/sdk/go` (Go 1.25.13, grpc v1.83.2, protobuf v1.36.11) ships generated stubs only for openshell/datamodel/sandbox/options protos (`sdk/go/proto/openshellv1` etc.) plus a client-go-style SDK (`v1.NewClient`, `client.Policy().GetDraft/ApproveDraftChunk`, `client.Config().Update`, `client.Sandboxes().ListAll`); you must run buf with `M` mappings yourself to generate `supervisor_middleware.proto`, `gateway_interceptor.proto`, and `extension.proto` because no `go_package` options exist.
