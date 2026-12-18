"""Spectra Assure scanning through the reversinglabs/rl-scanner container.

rl-scanner wraps rl-secure. Inputs we rely on (docs.secure.software/cli/integrations/docker-image):
  env  RLSECURE_ENCODED_LICENSE, RLSECURE_SITE_KEY (required), RLSECURE_PROXY_*
  args rl-scan --package-path <file> --report-path <empty dir> --report-format rl-json,cyclonedx,sarif
       [--rl-store <dir> --purl pkg:type/ns/name@ver --diff-with <ver> --replace]
  exit 0 = CI PASS, non-zero = FAIL or analysis error

Air-gapped: point RLSECURE_* at the T1000-backed rl-scanner build RL provides on request;
the command line is identical.

The rl-json report carries the pass/fail status and, for ML models, the ML-BOM under the
bill of materials. We keep the whole report next to the artifact digest.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

RL_SCANNER_IMAGE = os.environ.get("RL_SCANNER_IMAGE", "reversinglabs/rl-scanner:latest")


@dataclass
class AssureResult:
    passed: bool
    exit_code: int
    report_dir: Path
    rl_json: Optional[dict]
    ml_models: list[dict]
    violations: list[dict]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha1_file(path: Path) -> str:
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_file(path: Path, report_dir: Path, purl: str | None = None, rl_store: Path | None = None,
              diff_with: str | None = None, rl_level: int | None = None, docker: str = "docker") -> AssureResult:
    """Run rl-scan on one artifact. report_dir must be empty (rl-scanner requirement)."""
    report_dir.mkdir(parents=True, exist_ok=True)
    if any(report_dir.iterdir()):
        raise RuntimeError(f"report dir must be empty: {report_dir}")
    pkg_dir = path.parent.resolve()
    cmd = [docker, "run", "--rm", "-u", f"{os.getuid()}:{os.getgid()}",
           "-v", f"{pkg_dir}:/packages:ro", "-v", f"{report_dir.resolve()}:/report",
           "-e", "RLSECURE_ENCODED_LICENSE", "-e", "RLSECURE_SITE_KEY"]
    for k in ("RLSECURE_PROXY_SERVER", "RLSECURE_PROXY_PORT", "RLSECURE_PROXY_USER", "RLSECURE_PROXY_PASSWORD"):
        if k in os.environ:
            cmd += ["-e", k]
    if rl_store:
        cmd += ["-v", f"{rl_store.resolve()}:/rl-store"]
    cmd += [RL_SCANNER_IMAGE, "rl-scan", f"--package-path=/packages/{path.name}", "--report-path=/report",
            "--report-format=rl-json,cyclonedx,sarif,rl-checks"]
    if rl_store and purl:
        cmd += ["--rl-store=/rl-store", f"--purl={purl}"]
        if diff_with:
            cmd += [f"--diff-with={diff_with}"]
    elif rl_level:
        cmd += [f"--rl-level={rl_level}"]
    # Docker receives a fixed argument list without a shell; inputs remain arguments.
    proc = subprocess.run(cmd, text=True, capture_output=True)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
    rl_json = None
    for cand in report_dir.rglob("*.rl.json"):
        rl_json = json.loads(cand.read_text())
        break
    if rl_json is None:
        for cand in report_dir.rglob("*.json"):
            if "rl" in cand.name:
                rl_json = json.loads(cand.read_text())
                break
    return AssureResult(passed=proc.returncode == 0, exit_code=proc.returncode, report_dir=report_dir,
                        rl_json=rl_json, ml_models=_ml_models(rl_json), violations=_violations(rl_json))


def _walk(obj, key):
    """Yield every value under any dict key == key (report layouts vary by version)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                yield v
            yield from _walk(v, key)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v, key)


def _ml_models(rl_json) -> list[dict]:
    out = []
    for v in _walk(rl_json or {}, "ml_models"):
        if isinstance(v, list):
            out.extend(x for x in v if isinstance(x, dict))
        elif isinstance(v, dict):
            out.extend(x for x in v.values() if isinstance(x, dict))
    return out


def _violations(rl_json) -> list[dict]:
    out = []
    for v in _walk(rl_json or {}, "violations"):
        if isinstance(v, dict):
            out.extend({"id": k, **(x if isinstance(x, dict) else {})} for k, x in v.items())
        elif isinstance(v, list):
            out.extend(x for x in v if isinstance(x, dict))
    return out


def scan_image(ref: str, workdir: Path, docker: str = "docker") -> tuple[str, Path]:
    """Save an OCI image to a tar (what Spectra Assure unpacks) and return (manifest digest, tar path).

    Uses `docker save`; replace with `crane pull --format oci` in registries without a daemon.
    """
    subprocess.run([docker, "pull", ref], check=True, capture_output=True)
    digest = subprocess.run([docker, "inspect", "--format", "{{index .RepoDigests 0}}", ref],
                            check=True, capture_output=True, text=True).stdout.strip()
    sha = digest.split("@sha256:")[-1]
    tar = workdir / f"{sha}.tar"
    with open(tar, "wb") as f:
        subprocess.run([docker, "save", ref], check=True, stdout=f)
    return sha, tar
