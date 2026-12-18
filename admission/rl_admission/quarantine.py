"""Stage artifacts and promote only the bytes matching their recorded digest.

The caller must keep the quarantine directory and staged file protected from
modification or replacement between staging and completion of scanning. A
pathname cannot bind an external scanner's reads to these bytes: a writer can
substitute content during the scan and restore it before promotion. Read-only
file permissions do not protect against the file owner or privileged writers.
"""

import hashlib
import os
from pathlib import Path
import stat
import tempfile


def _open_regular(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("artifact must be a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _copy_and_hash(source, target) -> str:
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        target.write(chunk)
        digest.update(chunk)
    return digest.hexdigest()


def stage_artifact(source: Path, quarantine_dir: Path) -> tuple[Path, str]:
    """Copy source to a unique, read-only quarantine file and return its digest."""
    with _open_regular(source) as src:
        fd, name = tempfile.mkstemp(prefix="artifact-", dir=quarantine_dir)
        try:
            with os.fdopen(fd, "wb") as staged:
                digest = _copy_and_hash(src, staged)
                staged.flush()
                os.fchmod(staged.fileno(), 0o400)
        except BaseException:
            os.unlink(name)
            raise
    return Path(name), digest


def promote_artifact(staged: Path, destination: Path, expected_sha256: str) -> None:
    """Copy and verify staged bytes before atomically replacing destination."""
    with _open_regular(staged) as src:
        # A private directory prevents substitution of the temporary pathname.
        with tempfile.TemporaryDirectory(prefix=".promotion-", dir=destination.parent) as temp_dir:
            temporary = Path(temp_dir) / "artifact"
            with temporary.open("xb") as target:
                digest = _copy_and_hash(src, target)
            if digest != expected_sha256:
                raise ValueError("artifact digest mismatch")
            os.replace(temporary, destination)
