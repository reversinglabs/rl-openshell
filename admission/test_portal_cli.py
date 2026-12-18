import contextlib
import io
import os
import sys
import unittest
from unittest.mock import patch

from rl_admission import __main__
from rl_admission.portal_scan import PortalScanEvidence


class PortalCliTests(unittest.TestCase):
    def run_cli(self, evidence):
        output = io.StringIO()
        env = {"RLPORTAL_SERVER": "https://portal.example", "RLPORTAL_ORG": "org",
               "RLPORTAL_GROUP": "group", "RLPORTAL_ACCESS_TOKEN": "secret-token"}
        with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", ["rl_admission", "scan-portal", "artifact"]), \
             patch("rl_admission.portal_scan.scan_portal_file", return_value=evidence) as scan, \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            with self.assertRaises(SystemExit) as result:
                __main__.main()
        self.assertNotIn("secret-token", output.getvalue())
        return result.exception.code, output.getvalue(), scan

    def test_completed_is_observation(self):
        code, output, scan = self.run_cli(PortalScanEvidence(state="completed", local_sha256="a" * 64))
        self.assertEqual(code, 0)
        self.assertIn("completed", output)
        self.assertIn("observation", output)
        scan.assert_called_once()

    def test_incomplete_and_error_are_redacted(self):
        for state in ("incomplete", "error"):
            with self.subTest(state=state):
                code, output, _ = self.run_cli(PortalScanEvidence(state=state, error="secret-token"))
                self.assertNotEqual(code, 0)
                self.assertIn(state, output)
