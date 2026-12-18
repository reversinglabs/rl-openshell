"""Dataset admission profile.

Scope (decided 2026-10-15): a dataset is admitted when it carries no malicious
or executable content and every member is hashed and inventoried. Statistical
poisoning and label manipulation are out of scope.

Pipeline for one dataset root (directory, archive, or a Hugging Face snapshot):
  1. Walk every file; for archives (zip/tar/7z) let Spectra Detect decompose them.
  2. Hash every member (sha256 + sha1).
  3. Identify members by magic; executables, scripts and pickle streams are findings.
  4. Resolve every member against Spectra Intelligence TCA-0101 (bulk, 100 per call).
  5. Submit the whole archive (or each top-level file) to Spectra Detect
     /api/tiscale/v1/upload/sync with report_type=large&view=flat so every
     extracted member gets a Spectra Core classification.
  6. Write dataset-bom.json (members, hashes, types, classifications, findings)
     and a verdict keyed by the sha256 of the sorted member-hash list.

Spectra Assure is also run on the root (scan_file) when the dataset ships
loaders, notebooks or model files alongside the data; its result is merged.
"""
from __future__ import annotations

import hashlib
import json
import os
import tarfile
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

import requests

EXEC_MAGIC = [b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"]
PICKLE_MAGIC = [b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"]
SCRIPT_EXT = {".py", ".sh", ".ps1", ".bat", ".cmd", ".js", ".rb", ".pl", ".ipynb"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst"}


@dataclass
class Member:
    path: str
    size: int
    sha256: str
    sha1: str
    kind: str                      # data | executable | script | pickle | archive | model | notebook
    classification: str = "unknown"
    threat_name: str = ""
    findings: list[str] = field(default_factory=list)


def kind_of(path: Path, head: bytes) -> str:
    if any(head.startswith(m) for m in EXEC_MAGIC):
        return "executable"
    if any(head.startswith(m) for m in PICKLE_MAGIC) or path.suffix in {".pkl", ".pickle", ".pt", ".pth"}:
        return "pickle"
    if path.suffix == ".ipynb":
        return "notebook"
    if path.suffix in SCRIPT_EXT or head.startswith(b"#!"):
        return "script"
    if path.suffix in ARCHIVE_EXT or head.startswith(b"PK\x03\x04"):
        return "archive"
    if path.suffix in {".safetensors", ".gguf", ".onnx", ".h5", ".keras", ".joblib", ".npy", ".npz"}:
        return "model"
    return "data"


def hash_file(path: Path) -> tuple[str, str, bytes]:
    h256, h1 = hashlib.sha256(), hashlib.sha1()
    head = b""
    with open(path, "rb") as f:
        first = True
        for chunk in iter(lambda: f.read(1 << 20), b""):
            if first:
                head, first = chunk[:64], False
            h256.update(chunk)
            h1.update(chunk)
    return h256.hexdigest(), h1.hexdigest(), head


def walk(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, _, files in os.walk(root):
        for name in files:
            yield Path(dirpath) / name


def inventory(root: Path) -> list[Member]:
    members = []
    for p in walk(root):
        s256, s1, head = hash_file(p)
        k = kind_of(p, head)
        m = Member(path=str(p.relative_to(root if root.is_dir() else root.parent)), size=p.stat().st_size,
                   sha256=s256, sha1=s1, kind=k)
        if k in ("executable", "script", "pickle", "notebook"):
            m.findings.append(f"{k} inside dataset")
        members.append(m)
    return members


def reputation(members: list[Member], user: str, password: str, base="https://data.reversinglabs.com") -> None:
    """TCA-0101 bulk: <=100 hashes per request, Content-Type application/octet-stream."""
    by_sha1 = {m.sha1: m for m in members}
    hashes = list(by_sha1)
    for i in range(0, len(hashes), 100):
        body = {"rl": {"query": {"hash_type": "sha1", "hashes": hashes[i:i + 100]}}}
        r = requests.post(f"{base}/api/databrowser/malware_presence/bulk_query/json?extended=true&show_hashes=true",
                          auth=(user, password), data=json.dumps(body),
                          headers={"Content-Type": "application/octet-stream"}, timeout=30)
        r.raise_for_status()
        for e in r.json().get("rl", {}).get("entries", []):
            sha1 = (e.get("query_hash") or {}).get("sha1") or e.get("sha1", "")
            m = by_sha1.get(sha1.lower())
            if m:
                m.classification = e.get("status", "UNKNOWN").lower()
                m.threat_name = e.get("threat_name", "")


def detect_scan(root: Path, worker: str, token: str) -> dict:
    """Submit the dataset (archived if a directory) to Spectra Detect for full decomposition."""
    import shutil, tempfile
    src = root
    tmp = None
    if root.is_dir():
        tmp = tempfile.mkdtemp()
        src = Path(shutil.make_archive(os.path.join(tmp, root.name), "zip", root))
    with open(src, "rb") as f:
        r = requests.post(f"{worker}/api/tiscale/v1/upload/sync?report_type=large&view=flat",
                          headers={"Authorization": f"Token {token}"}, files={"file": (src.name, f)}, timeout=3600)
    r.raise_for_status()
    rep = r.json()
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    worst = 0
    for e in rep.get("tc_report", []):
        worst = max(worst, (e.get("classification") or {}).get("classification", 0))
    rep["_worst"] = {0: "unknown", 1: "known", 2: "suspicious", 3: "malicious"}[worst]
    return rep


def dataset_digest(members: list[Member]) -> str:
    h = hashlib.sha256()
    for m in sorted(members, key=lambda x: x.path):
        h.update(f"{m.path}\0{m.sha256}\n".encode())
    return h.hexdigest()


def write_bom(root: Path, members: list[Member], detect_report: dict | None, out: Path) -> dict:
    bom = {
        "dataset": str(root), "digest": dataset_digest(members), "member_count": len(members),
        "members": [asdict(m) for m in members],
        "findings": [f"{m.path}: {f}" for m in members for f in m.findings],
        "worst_member_classification": max((m.classification for m in members),
                                           key=lambda c: {"unknown": 0, "known": 1, "suspicious": 2, "malicious": 3}.get(c, 0), default="unknown"),
        "detect_worst": (detect_report or {}).get("_worst"),
    }
    out.write_text(json.dumps(bom, indent=2))
    return bom


def admit(bom: dict, allow_scripts: bool = False) -> tuple[bool, str]:
    if bom["worst_member_classification"] in ("malicious", "suspicious") or bom.get("detect_worst") in ("malicious", "suspicious"):
        return False, "member classified " + str(bom.get("detect_worst") or bom["worst_member_classification"])
    exec_findings = [f for f in bom["findings"] if "executable" in f or "pickle" in f]
    if exec_findings:
        return False, f"{len(exec_findings)} executable/pickle members"
    script_findings = [f for f in bom["findings"] if "script" in f or "notebook" in f]
    if script_findings and not allow_scripts:
        return False, f"{len(script_findings)} script/notebook members (use --allow-scripts if these are reviewed loaders)"
    return True, "no malicious or executable content; all members inventoried"
