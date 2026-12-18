"""Shared verdict store (same JSON schema as services/internal/verdict)."""
from __future__ import annotations

import fcntl
import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


@dataclass
class Verdict:
    sha256: str
    classification: str                 # malicious | suspicious | known | unknown
    source: str                         # spectra-assure | spectra-detect | spectra-detect-insight | spectra-intelligence
    artifact_kind: str                  # image | skill | package | model | dataset | body
    sha1: str = ""
    threat_name: str = ""
    policy_version: str = ""
    threatdb_version: str = ""
    assure_pass: Optional[bool] = None
    reference: str = ""
    report_uri: str = ""
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    revoked: bool = False
    revoked_reason: str = ""

    def approved(self) -> bool:
        if self.revoked:
            return False
        if self.assure_pass is not None:
            return self.assure_pass and self.classification not in ("malicious", "suspicious")
        return self.classification == "known"


class VerdictStore:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)

    def _load(self) -> list[dict]:
        if not self.path.exists():
            return []
        return json.loads(self.path.read_text() or "[]")

    def put(self, v: Verdict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock = open(str(self.path) + ".lock", "w")
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            items = [i for i in self._load() if i.get("sha256") != v.sha256]
            d = {k: val for k, val in asdict(v).items() if val not in ("", None, False)}
            d["sha256"] = v.sha256
            d["classification"] = v.classification
            if v.assure_pass is not None:
                d["assure_pass"] = v.assure_pass
            items.append(d)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent)
            with os.fdopen(fd, "w") as f:
                json.dump(items, f, indent=2)
            os.replace(tmp, self.path)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    def get(self, sha256: str) -> Optional[dict]:
        for i in self._load():
            if i.get("sha256") == sha256.lower():
                return i
        return None

    def revoke(self, sha256: str, reason: str) -> bool:
        items = self._load()
        hit = False
        for i in items:
            if i.get("sha256") == sha256.lower():
                i["revoked"], i["revoked_reason"], hit = True, reason, True
        if hit:
            self.path.write_text(json.dumps(items, indent=2))
        return hit
