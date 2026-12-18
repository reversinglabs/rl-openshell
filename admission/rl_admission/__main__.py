"""CLI entry point. See package docstring."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from . import assure, dataset
from .verdicts import Verdict, VerdictStore


def cmd_scan_portal(a):
    """Report a Portal observation without creating an admission verdict."""
    from .portal_scan import scan_portal_file

    try:
        evidence = scan_portal_file(Path(a.path), os.environ.get("RLPORTAL_SERVER", ""),
                                    os.environ.get("RLPORTAL_ORG", ""),
                                    os.environ.get("RLPORTAL_GROUP", ""),
                                    os.environ.get("RLPORTAL_ACCESS_TOKEN", ""))
        state = evidence.state if evidence.state in ("completed", "incomplete") else "error"
    except Exception:
        state = "error"
    print(json.dumps({"observation": state}))
    raise SystemExit(0 if state == "completed" else 1)


def cmd_scan_dependencies(a):
    """Check a supported manifest or PURL through the configured connection."""
    command = ["rl-protect", "scan", a.target, "--connection-id", a.connection_id,
               "--profile", a.profile, "--return-status"]
    try:
        result = subprocess.run(command, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"rl-protect scan could not complete: {type(exc).__name__}", file=sys.stderr)
        sys.exit(2)
    # 0 is PASS, 1 is non-PASS/error, and 2 is an incomplete assessment.
    sys.exit(result.returncode if result.returncode in (0, 1, 2) else 2)


def cmd_scan_image(a):
    store = VerdictStore(a.store)
    work = Path(tempfile.mkdtemp())
    sha, tar = assure.scan_image(a.ref, work)
    res = assure.scan_file(tar, work / "report", rl_level=a.rl_level)
    v = Verdict(sha256=sha, classification="known" if res.passed else "suspicious", source="spectra-assure",
                artifact_kind="image", assure_pass=res.passed, reference=a.ref,
                policy_version=f"rl-level-{a.rl_level}", report_uri=str(res.report_dir))
    store.put(v)
    print(json.dumps({"digest": sha, "passed": res.passed, "exit_code": res.exit_code,
                      "violations": [x.get("id") for x in res.violations][:50], "report_dir": str(res.report_dir)}, indent=2))
    if res.passed and a.promote_to:
        subprocess.run(["crane", "copy", f"{a.ref.split('@')[0].split(':')[0]}@sha256:{sha}", f"{a.promote_to}@sha256:{sha}"], check=True)
        print(f"promoted to {a.promote_to}@sha256:{sha}")
    sys.exit(0 if res.passed else 1)


def cmd_scan_file(a):
    store = VerdictStore(a.store)
    p = Path(a.path)
    rep = Path(tempfile.mkdtemp()) / "report"
    res = assure.scan_file(p, rep, purl=a.purl, rl_store=Path(a.rl_store) if a.rl_store else None,
                           diff_with=a.diff_with, rl_level=a.rl_level)
    s256, s1 = assure.sha256_file(p), assure.sha1_file(p)
    v = Verdict(sha256=s256, sha1=s1, classification="known" if res.passed else "suspicious", source="spectra-assure",
                artifact_kind=a.kind, assure_pass=res.passed, reference=a.purl or p.name,
                policy_version=f"rl-level-{a.rl_level}", report_uri=str(res.report_dir))
    store.put(v)
    out = {"sha256": s256, "passed": res.passed, "exit_code": res.exit_code, "ml_models": res.ml_models[:20],
           "violations": [x.get("id") for x in res.violations][:50], "report_dir": str(res.report_dir)}
    print(json.dumps(out, indent=2))
    sys.exit(0 if res.passed else 1)


def cmd_dataset(a):
    root = Path(a.path)
    members = dataset.inventory(root)
    if os.environ.get("RL_TICLOUD_USER"):
        dataset.reputation(members, os.environ["RL_TICLOUD_USER"], os.environ["RL_TICLOUD_PASSWORD"],
                           os.environ.get("RL_TICLOUD_URL", "https://data.reversinglabs.com"))
    rep = None
    if a.detect_url:
        rep = dataset.detect_scan(root, a.detect_url, os.environ.get("RL_DETECT_TOKEN", ""))
    bom = dataset.write_bom(root, members, rep, Path(a.bom))
    ok, why = dataset.admit(bom, allow_scripts=a.allow_scripts)
    VerdictStore(a.store).put(Verdict(sha256=bom["digest"], classification="known" if ok else "suspicious",
                                      source="spectra-detect" if rep else "spectra-intelligence", artifact_kind="dataset",
                                      assure_pass=ok, reference=str(root), report_uri=a.bom))
    print(json.dumps({"digest": bom["digest"], "admitted": ok, "reason": why, "members": len(members),
                      "findings": bom["findings"][:50]}, indent=2))
    sys.exit(0 if ok else 1)


def run_revoke_command(template, **values):
    # Split the operator's command before substituting untrusted event fields.
    command = [part.format(**values) for part in shlex.split(template)]
    subprocess.run(command)


def cmd_revoke_hook(a):
    """Receives rl-enrich revoke events and runs the operator's retire commands."""
    store = VerdictStore(a.store)

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            ev = json.loads(self.rfile.read(n) or b"{}")
            sha, kind, ref = ev.get("sha256", ""), ev.get("artifact_kind", ""), ev.get("reference", "")
            store.revoke(sha, ev.get("reason", "rl reclassification"))
            cmds = {
                "image": a.retire_image, "package": a.retire_package, "model": a.retire_package,
                "dataset": a.retire_package,
            }
            cmd = cmds.get(kind)
            if cmd:
                run_revoke_command(cmd, sha256=sha, reference=ref)
            if a.ticket_cmd:
                run_revoke_command(a.ticket_cmd, sha256=sha, reference=ref, kind=kind, reason=ev.get("reason", ""))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            sys.stderr.write("revoke-hook: " + (args[0] % args[1:]) + "\n")

    print(f"revoke hook listening on :{a.port}")
    HTTPServer(("", a.port), H).serve_forever()


def main():
    ap = argparse.ArgumentParser(prog="rl_admission")
    ap.add_argument("--store", default=os.environ.get("RL_VERDICT_STORE", "/var/lib/rl-openshell/verdicts.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan-portal", help="observe Portal analysis of one local file")
    p.add_argument("path"); p.set_defaults(fn=cmd_scan_portal)
    p = sub.add_parser("scan-dependencies", help="scan a supported manifest or package URL with rl-protect")
    p.add_argument("target"); p.add_argument("--connection-id", default="default")
    p.add_argument("--profile", choices=("minimum", "baseline", "hardened"), default="hardened")
    p.set_defaults(fn=cmd_scan_dependencies)

    p = sub.add_parser("scan-image"); p.add_argument("ref"); p.add_argument("--rl-level", type=int, default=5)
    p.add_argument("--promote-to", help="approved repository, e.g. registry.corp/approved/agent-base"); p.set_defaults(fn=cmd_scan_image)

    p = sub.add_parser("scan-file"); p.add_argument("path"); p.add_argument("--kind", default="package", choices=["skill", "package", "model", "dataset"])
    p.add_argument("--purl"); p.add_argument("--rl-store"); p.add_argument("--diff-with"); p.add_argument("--rl-level", type=int, default=5)
    p.set_defaults(fn=cmd_scan_file)

    p = sub.add_parser("dataset"); p.add_argument("path"); p.add_argument("--bom", default="dataset-bom.json")
    p.add_argument("--detect-url", help="Spectra Detect worker, e.g. https://tiscale-worker-01"); p.add_argument("--allow-scripts", action="store_true")
    p.set_defaults(fn=cmd_dataset)

    p = sub.add_parser("revoke-hook", description="Retire commands use quoted arguments, not shell syntax."); p.add_argument("--port", type=int, default=8088)
    p.add_argument("--retire-image", default="crane delete {reference}@sha256:{sha256}")
    p.add_argument("--retire-package", default="")
    p.add_argument("--ticket-cmd", default="")
    p.set_defaults(fn=cmd_revoke_hook)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
