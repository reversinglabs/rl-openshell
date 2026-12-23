# ReversingLabs extension services for NVIDIA OpenShell

> **Status: preview.** The services are tested with unit and in-process tests and have
> been run against an OpenShell 0.1.4 gateway in a lab. They aren't yet supported for
> production use.

[NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) runs AI agents in sandboxes and lets
extension services inspect and govern what the agents do. This repository adds
ReversingLabs file and threat intelligence to those extension points:

| Service | OpenShell extension point | What it does |
|---|---|---|
| `rl-inspect` | Supervisor middleware (registered twice: fast and deep) | Inspects files that agents download or upload. The fast path looks up the file hash in Spectra Detect Insight; the deep path has Insight scan the file. Malicious content is denied. Optionally checks destination URL/domain reputation with Spectra Intelligence. |
| `rl-interceptor` | Gateway interceptor | Guards gateway admin calls: can require sandbox images with an approved verdict, blocks policy changes that weaken controls, and refuses approval of agent network proposals to malicious hosts (Spectra Intelligence). |
| `rl-enrich` | OCSF log (sidecar/DaemonSet) | Enriches the gateway's OCSF events with Spectra Intelligence and revokes verdicts when a file is reclassified. |
| `rl_admission` | CI tool (Python) | Scans sandbox images, skills, packages and models with Spectra Assure before use and records verdicts. |

The inline services fail closed: if they can't decide, the gateway blocks the traffic.

## Requirements

- NVIDIA OpenShell 0.1.x on Kubernetes, with the Agent Sandbox controller.
  See `docs/COMPAT.md` for tested versions.
- **Spectra Detect Insight** (ReversingLabs, licensed) reachable from the cluster, for `rl-inspect`.
- Optional: a **Spectra Intelligence** account (destination reputation, proposal review, `rl-enrich`)
  and **Spectra Assure** (`rl_admission`).
- To build: Go 1.24, Docker or another OCI builder, Helm 3. Python 3.10+ for `rl_admission`.

## Build and test

```sh
cd services
go vet ./cmd/... ./internal/... && go test ./...     # unit + in-process tests
./tests/e2e/run-local-poc.sh                          # synthetic end-to-end demo, no cluster needed
for b in rl-inspect rl-interceptor rl-enrich; do        # optional: your own images
  docker build -f build/Dockerfile --build-arg BIN=$b -t <your-registry>/$b:<tag> .
done
```

`make build`/`make images` additionally run a dependency screen with ReversingLabs tooling
and require `DEPENDENCY_INPUTS`; the plain `go`/`docker` commands above don't.

`rl_admission` is an installable Python package (Python 3.10+, Linux or macOS; not on PyPI yet):

```sh
pip install "git+https://github.com/reversinglabs/rl-openshell@main#subdirectory=admission"
rl-admission --help
```

See `admission/README.md` for each command and the ReversingLabs products and tools it needs.

## Container images

Each release tag (`vX.Y.Z`) builds the images with GitHub Actions and publishes them to
GitHub Container Registry, signed with Sigstore cosign (keyless) and with an SBOM and build provenance:

```text
ghcr.io/reversinglabs/rl-openshell/rl-inspect:<version>
ghcr.io/reversinglabs/rl-openshell/rl-interceptor:<version>
ghcr.io/reversinglabs/rl-openshell/rl-enrich:<version>
```

Images are `linux/amd64`, built `FROM scratch`, and run as non-root (UID 65532). Verify an image before use:

```sh
cosign verify ghcr.io/reversinglabs/rl-openshell/rl-inspect:<version> \
  --certificate-identity-regexp '^https://github.com/reversinglabs/rl-openshell/\.github/workflows/images\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/reversinglabs/rl-openshell/rl-inspect:<version> --repo reversinglabs/rl-openshell
```

## Deploy

1. Install OpenShell with the RL overlay values in `deploy/openshell/`
   (`openshell-helm-values.rl.yaml`, `gateway.rl.toml`, `policy.rl-baseline.yaml`, `settings.sh`).
2. Install Spectra Detect Insight; example values are in `deploy/insight/`.
3. Create the credential Secrets and install the chart in `deploy/helm/rl-openshell/`.
   Its README lists every Secret, setting and default.

```sh
helm install rl-openshell deploy/helm/rl-openshell -n rl-openshell --create-namespace \
  --set gateway.issuer=openshell-gateway:<gateway_id> \
  --set insight.url=https://<insight-host>
```

The chart uses the published images by default. To use your own build, set `image.registry`
(and `imagePullSecrets` for a private registry). Pin `image.digests` in production.

The chart refuses a plain-`http://` Insight URL unless you set
`insight.allowInsecureTransport=true`, which is meant only for isolated test networks.

## Documentation

| Document | Content |
|---|---|
| `deploy/helm/rl-openshell/README.md` | Chart: credentials, settings, install |
| `docs/07-runbook.md` | Operations: authentication, transport, failure behaviour |
| [ReversingLabs documentation](https://docs.reversinglabs.com/) | The ReversingLabs products and APIs the services call (Spectra Detect Insight, Spectra Intelligence, Spectra Assure) |
| [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) | OpenShell itself, including its extension protocols and configuration |
| `docs/COMPAT.md` | Tested OpenShell, Insight and protocol versions |

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0; see [LICENSE](LICENSE). [NOTICE](NOTICE) credits the NVIDIA OpenShell
protocol definitions included in `services/proto/openshell/` and the code generated from them.

NVIDIA and OpenShell are trademarks of NVIDIA Corporation. This project is maintained by
ReversingLabs and isn't affiliated with or endorsed by NVIDIA.
