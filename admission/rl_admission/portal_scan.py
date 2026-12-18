"""Observe Portal File Stream analysis of the exact supplied bytes.

Category assessments are evidence, not an overall policy approval verdict.
The caller supplies its environment-loaded Portal token; credentials and response
bodies are never included in errors.
"""
from __future__ import annotations

import hashlib
import os
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests


MAX_POLLS = 20
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
POLL_INTERVAL = 2
REQUEST_TIMEOUT = (10, 30)
CATEGORIES = ("hardening", "licenses", "malware", "secrets", "tampering", "vulnerabilities")


@dataclass
class PortalScanEvidence:
    state: str = "error"
    file_id: str | None = None
    local_sha256: str | None = None
    remote_sha256: str | None = None
    analysis_status: str | None = None
    assessment_status: dict[str, str] = field(default_factory=dict)
    error: str | None = None


def scan_portal_file(path: Path, endpoint: str, organization: str, group: str,
                     token: str) -> PortalScanEvidence:
    """Upload once, poll boundedly, and bind completed observations to SHA-256.

    No redirects, remote deletion, or approval verdict. HTTPS certificate and
    hostname verification are mandatory. Errors contain fixed codes only.
    """
    result = PortalScanEvidence()
    try:
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment
                or parsed.path not in ("", "/")):
            result.error = "invalid_endpoint"
            return result
        # Force validation of malformed ports before constructing any request.
        parsed.port
        if (not token or not token.strip() or "\r" in token or "\n" in token
                or not organization.strip() or not group.strip()):
            result.error = "missing_or_invalid_configuration"
            return result
        if not stat.S_ISREG(path.stat().st_mode):
            result.error = "artifact_not_regular_file"
            return result
        # Nonblocking open prevents a swapped-in FIFO from hanging the scanner.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as artifact:
            info = os.fstat(artifact.fileno())
            if not stat.S_ISREG(info.st_mode):
                result.error = "artifact_not_regular_file"
                return result
            if info.st_size > MAX_ARTIFACT_BYTES:
                result.error = "artifact_too_large"
                return result
            payload = artifact.read(MAX_ARTIFACT_BYTES + 1)
        if len(payload) > MAX_ARTIFACT_BYTES:
            result.error = "artifact_too_large"
            return result
        result.local_sha256 = hashlib.sha256(payload).hexdigest()
        scope = f"{quote(organization, safe='')}/{quote(group, safe='')}"
        base = endpoint.rstrip("/") + "/api/public/v1"
        headers = {"Authorization": f"Bearer {token}"}
        # Encoding the filename prevents header injection without changing bytes.
        upload_headers = {**headers, "Content-Type": "application/octet-stream",
                          "Content-Disposition": f'attachment; filename="{quote(path.name, safe="")}"'}
        with requests.Session() as session:
            response = session.post(f"{base}/scan/{scope}/filestream", data=payload,
                                    headers=upload_headers, timeout=REQUEST_TIMEOUT,
                                    allow_redirects=False, verify=True)
            if response.status_code != 201:
                result.error = "upload_http_error"
                return result
            file_id = response.json()["id"]
            if not isinstance(file_id, str) or not file_id.strip():
                raise ValueError("invalid file id")
            result.file_id = file_id
            status_url = f"{base}/status/{scope}/filestream/{quote(file_id, safe='')}"
            for attempt in range(MAX_POLLS):
                response = session.get(status_url, headers=headers, timeout=REQUEST_TIMEOUT,
                                       allow_redirects=False, verify=True)
                if response.status_code != 200:
                    result.error = "status_http_error"
                    return result
                analysis = response.json()["analysis"]
                status = analysis["status"]
                if not isinstance(status, str) or not status:
                    raise ValueError("invalid analysis status")
                result.analysis_status = status
                if status in ("FAILED", "ERROR", "CANCELED", "CANCELLED"):
                    result.error = "analysis_failed"
                    return result
                if status == "DONE":
                    report = analysis["report"]
                    hashes = report["info"]["file"]["hashes"]
                    digests = [value for name, value in hashes if name == "sha256"]
                    if len(digests) != 1 or not isinstance(digests[0], str):
                        result.error = "missing_or_invalid_sha256"
                        return result
                    result.remote_sha256 = digests[0]
                    if result.remote_sha256 != result.local_sha256:
                        result.error = "sha256_mismatch"
                        return result
                    assessments = report["metadata"]["assessments"]
                    for category in CATEGORIES:
                        value = assessments[category]["status"]
                        if not isinstance(value, str) or not value.strip():
                            raise ValueError("invalid assessment")
                        result.assessment_status[category] = value
                    result.state = "completed"
                    return result
                if attempt + 1 < MAX_POLLS:
                    time.sleep(POLL_INTERVAL)
            result.state = "incomplete"
            result.error = "analysis_incomplete"
    except requests.RequestException:
        result.error = "transport_error"
    except OSError:
        result.error = "artifact_read_error"
    except (ValueError, KeyError, TypeError, AttributeError):
        result.error = "invalid_response_or_configuration"
    return result
