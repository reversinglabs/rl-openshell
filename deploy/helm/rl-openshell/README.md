# rl-openshell Helm chart

Deploys the ReversingLabs extension services for NVIDIA OpenShell:

| Workload | Kind | Role |
|---|---|---|
| `rl-inspect-fast`, `rl-inspect-deep` | Deployment + Service (gRPC 50051) | Supervisor middleware: inline hash lookup (fast) and Insight scan (deep) |
| `rl-interceptor` | Deployment + Service (gRPC 18081) | Gateway interceptor, registered as `rl-governance` |
| `rl-enrich` | DaemonSet (optional) | Enriches the gateway's OCSF log with Spectra Intelligence |
| `rl-openshell-verdicts` | PersistentVolumeClaim (RWX) | Shared verdict store (`verdicts.json`) |
| `rl-openshell-baseline` | ConfigMap | Interceptor baseline (`files/baseline.json`) |

The chart does not install OpenShell, the Agent Sandbox controller or Spectra Detect Insight (FIE).

## Credentials and certificates

Every credential comes from a Kubernetes Secret in the release namespace. For each one you can either
**create it beforehand** (default) or **let the chart create it** from values at install time.

| Secret (value holding the name) | Keys | Used by | Create with the chart |
|---|---|---|---|
| `rl-spectra-intelligence` (`intelligence.secretName`) | `username`, `password` | `rl-interceptor`, `rl-enrich`; `rl-inspect` when `inspect.useIntelligence=true` | `intelligence.create=true`, `intelligence.username`, `intelligence.password` |
| `rl-openshell-gateway-token` (`gateway.tokenSecretName`) | `token` | `rl-interceptor` (operator token with policy-read scope) | `gateway.tokenCreate=true`, `gateway.token` |
| `openshell-gateway-ca` (`gateway.caSecretName`) | `ca.crt` | `rl-interceptor`; `rl-inspect` when `gateway.trustCA=true` | `gateway.caCreate=true`, `--set-file gateway.caCert=ca.crt` |
| `rl-openshell-tls` (`tls.secretName`) | `tls.crt`, `tls.key` | all services (their own gRPC TLS, issued by the CA the gateway trusts) | `tls.create=true`, `--set-file tls.cert=...`, `--set-file tls.key=...` |
| first entry of `imagePullSecrets` (none by default) | `.dockerconfigjson` | image pulls from a private registry | `registryCredentials.create=true`, `.server`, `.username`, `.password` |

Insight (FIE) needs no credentials. `rl-inspect` reaches it at `insight.url`.

### Option A: create the Secrets beforehand (recommended)

Credentials stay out of Helm values and release history.

```bash
NS=rl-openshell
kubectl -n "$NS" create secret generic rl-spectra-intelligence \
  --from-literal=username="$RL_TICLOUD_USER" --from-literal=password="$RL_TICLOUD_PASSWORD"
kubectl -n "$NS" create secret generic rl-openshell-gateway-token --from-literal=token="$RL_GATEWAY_TOKEN"
kubectl -n "$NS" create secret generic openshell-gateway-ca --from-file=ca.crt=./gateway-ca.crt
kubectl -n "$NS" create secret tls rl-openshell-tls --cert=./rl-openshell.crt --key=./rl-openshell.key
# only for a private registry (then set imagePullSecrets: [{name: rl-registry}]):
kubectl -n "$NS" create secret docker-registry rl-registry \
  --docker-server="$REGISTRY" --docker-username="$REG_USER" --docker-password="$REG_PASSWORD"
```

Use `--from-literal` with environment variables, as above, so the values don't land in shell history.

### Option B: let the chart create them

```bash
helm upgrade --install rl-openshell deploy/helm/rl-openshell -n rl-openshell \
  --set gateway.issuer=openshell-gateway:<gateway_id> \
  --set intelligence.create=true \
  --set intelligence.username="$RL_TICLOUD_USER" --set intelligence.password="$RL_TICLOUD_PASSWORD" \
  --set gateway.tokenCreate=true --set gateway.token="$RL_GATEWAY_TOKEN" \
  --set gateway.caCreate=true --set-file gateway.caCert=./gateway-ca.crt \
  --set tls.create=true --set-file tls.cert=./rl-openshell.crt --set-file tls.key=./rl-openshell.key
```

The chart stops with an error if a `create` flag is set without its values. Values passed this way are
stored in the Helm release Secret, so prefer option A outside labs. Don't set a `create` flag for a Secret
that already exists, or the install fails with an ownership conflict.

## Other settings

| Value | Default | Purpose |
|---|---|---|
| `gateway.issuer` | `""` (required) | Exact `openshell-gateway:<gateway_id>`; the services refuse to start without it |
| `gateway.jwksUrl`, `gateway.grpc` | `openshell-gateway.openshell.svc…:8080` | Where the gateway serves its JWKS and gRPC |
| `gateway.trustCA` | `true` | Mount the gateway CA into the pods and set `SSL_CERT_FILE` so the JWKS fetch trusts it |
| `nodeSelector`, `tolerations`, `affinity` | empty | Placement of the `rl-inspect` and `rl-interceptor` pods |
| `podSecurityContext` | non-root, UID/GID/fsGroup 65532 | fsGroup makes the shared verdict volume writable |
| `inspect.useIntelligence` | `true` | Pass Spectra Intelligence credentials to `rl-inspect` (destination reputation) |
| `insight.allowInsecureTransport` | `false` | Allows a plain-HTTP Insight URL. Install fails with a clear error if `insight.url` is `http://` and this is `false`. Set `true` only on an isolated, trusted network |
| `enrich.enabled`, `enrich.nodeSelector` | `true`, `openshell.nvidia.com/gateway: "true"` | `rl-enrich` must run where the gateway writes `ocsf.jsonl` |
| `image.registry`, `image.tag`, `image.digests` | `ghcr.io/reversinglabs/rl-openshell`, `0.3.0`, none | Images are published by the repository's release workflow. A digest, when set, wins over the tag; pin digests in production |
| `imagePullSecrets` | `[]` | Needed only for a private registry |

