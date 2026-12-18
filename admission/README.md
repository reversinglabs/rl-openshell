# rl-openshell-admission

The admission plane for NVIDIA OpenShell: scans what agents will run (sandbox images, skills,
packages, models, datasets) with ReversingLabs **before** it's used, and records a verdict keyed
by SHA-256 in the shared verdict store that `rl-interceptor` and `rl-inspect` read.

## Install

Not on PyPI yet. Install from the repository (Linux or macOS, Python 3.10+):

```sh
pip install "git+https://github.com/reversinglabs/rl-openshell@main#subdirectory=admission"
rl-admission --help
```

From a checkout: `pip install ./admission`, or run without installing: `python -m rl_admission --help`.

## Commands

| Command | What it does | Needs |
|---|---|---|
| `scan-image REF` | Scans an OCI image with Spectra Assure and records a verdict for its digest; `--promote-to` copies an approved image | Docker (`reversinglabs/rl-scanner`), Spectra Assure licence (`RLSECURE_ENCODED_LICENSE`, `RLSECURE_SITE_KEY`); `crane` for promotion |
| `scan-file PATH` | Scans a file or archive (`--kind skill\|package\|model\|dataset`) | As above |
| `dataset PATH` | Dataset profile: unpacks, hashes members, flags executables, writes a dataset BOM | Optional: Spectra Intelligence (`RL_TICLOUD_USER`/`RL_TICLOUD_PASSWORD`), Spectra Detect (`--detect-url`, `RL_DETECT_TOKEN`) |
| `scan-dependencies TARGET` | Scans a manifest or package URL | `rl-protect` |
| `scan-portal PATH` | Observes a Spectra Assure Portal analysis of one file | Portal access (`RLPORTAL_SERVER`, `RLPORTAL_ORG`, `RLPORTAL_GROUP`, `RLPORTAL_ACCESS_TOKEN`) |
| `revoke-hook` | HTTP endpoint that retires an artifact when a verdict is revoked | `crane` (default retire command) |

The verdict store path comes from `--store` or `RL_VERDICT_STORE`. `RL_SCANNER_IMAGE` overrides the `rl-scanner` image.
`ci/github-actions-admission.yml` is an example pipeline.

## Tests

```sh
python -m unittest discover -q     # from this folder; needs requests
```

## License

Apache License 2.0; see `LICENSE` at the repository root.
