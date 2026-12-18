import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from rl_admission.portal_scan import CATEGORIES, scan_portal_file


class PortalScanTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "sample.zip"
        self.payload = b"PK\x03\x04\x00\xff\r\nexact bytes\x00"
        self.path.write_bytes(self.payload)
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.session_patch = patch("rl_admission.portal_scan.requests.Session")
        self.session = self.session_patch.start().return_value.__enter__.return_value
        self.addCleanup(self.session_patch.stop)
        self.session.post.return_value = self.response(201, {"id": "remote-id"})
        self.session.get.return_value = self.response(200, self.report())

    @staticmethod
    def response(code, body):
        return Mock(status_code=code, json=Mock(return_value=body))

    def report(self, digest=None):
        return {"analysis": {"status": "DONE", "report": {
            "info": {"file": {"hashes": [["sha256", digest or self.digest]]}},
            "metadata": {"assessments": {name: {"status": "pass"} for name in CATEGORIES}},
        }}}

    def scan(self, **kwargs):
        options = dict(path=self.path, endpoint="https://portal.example/",
                       organization="Example Org", group="group/a", token="test-token")
        options.update(kwargs)
        return scan_portal_file(**options)

    def test_oversized_artifact_is_rejected_without_upload(self):
        with patch("rl_admission.portal_scan.MAX_ARTIFACT_BYTES", len(self.payload) - 1):
            result = self.scan()
        self.assertEqual(result.error, "artifact_too_large")
        self.assertEqual(result.state, "error")
        self.session.post.assert_not_called()

    def test_fifo_is_rejected_without_upload(self):
        fifo = Path(self.directory.name) / "fifo"
        os.mkfifo(fifo)
        result = self.scan(path=fifo)
        self.assertEqual(result.error, "artifact_not_regular_file")
        self.assertEqual(result.state, "error")
        self.session.post.assert_not_called()

    def test_exact_bytes_and_completed_digest_observation(self):
        body = self.report()
        body["analysis"]["report"]["metadata"]["assessments"]["malware"]["status"] = "fail"
        self.session.get.side_effect = [self.response(200, {"analysis": {"status": "PROCESSING"}}),
                                        self.response(200, body)]
        with patch("rl_admission.portal_scan.time.sleep"):
            result = self.scan()
        self.assertEqual(result.state, "completed")
        self.assertEqual(result.file_id, "remote-id")
        self.assertEqual(result.local_sha256, self.digest)
        self.assertEqual(result.remote_sha256, self.digest)
        self.assertEqual(result.assessment_status["malware"], "fail")
        self.assertFalse(hasattr(result, "passed"))
        self.assertFalse(hasattr(result, "approved"))
        args, options = self.session.post.call_args
        self.assertEqual(args[0], "https://portal.example/api/public/v1/scan/Example%20Org/group%2Fa/filestream")
        self.assertEqual(options["data"], self.payload)
        self.assertEqual(options["headers"]["Authorization"], "Bearer test-token")
        self.assertEqual(options["headers"]["Content-Type"], "application/octet-stream")
        self.assertIn('filename="sample.zip"', options["headers"]["Content-Disposition"])
        for call in [self.session.post.call_args, *self.session.get.call_args_list]:
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertTrue(call.kwargs["verify"])
            self.assertEqual(call.kwargs["timeout"], (10, 30))
        self.assertEqual(self.session.get.call_args.args[0],
                         "https://portal.example/api/public/v1/status/Example%20Org/group%2Fa/filestream/remote-id")

    def test_mismatch_missing_and_failed_results_are_errors(self):
        missing_hash = self.report()
        missing_hash["analysis"]["report"]["info"]["file"]["hashes"] = []
        missing_category = self.report()
        del missing_category["analysis"]["report"]["metadata"]["assessments"]["malware"]
        cases = [(self.report("0" * 64), "sha256_mismatch"),
                 (missing_hash, "missing_or_invalid_sha256"),
                 (missing_category, "invalid_response_or_configuration"),
                 ({"analysis": {"status": "FAILED"}}, "analysis_failed"),
                 ({}, "invalid_response_or_configuration")]
        for body, error in cases:
            with self.subTest(error=error):
                self.session.get.return_value = self.response(200, body)
                result = self.scan()
                self.assertEqual(result.state, "error")
                self.assertEqual(result.error, error)

    def test_incomplete_analysis_is_bounded(self):
        self.session.get.return_value = self.response(200, {"analysis": {"status": "PROCESSING"}})
        with patch("rl_admission.portal_scan.MAX_POLLS", 3), patch("rl_admission.portal_scan.time.sleep"):
            result = self.scan()
        self.assertEqual(result.state, "incomplete")
        self.assertEqual(result.error, "analysis_incomplete")
        self.assertEqual(self.session.get.call_count, 3)

    def test_http_redirect_and_transport_errors_do_not_leak_secrets(self):
        for code in (301, 302, 307, 308, 401, 500):
            with self.subTest(code=code):
                self.session.post.return_value = self.response(code, {"secret": "test-token"})
                result = self.scan()
                self.assertEqual(result.error, "upload_http_error")
                self.assertNotIn("test-token", repr(result))
        self.session.post.return_value = self.response(201, {"id": "remote-id"})
        self.session.get.return_value = self.response(302, {})
        self.assertEqual(self.scan().error, "status_http_error")
        self.session.post.side_effect = requests.exceptions.SSLError("test-token")
        result = self.scan()
        self.assertEqual(result.error, "transport_error")
        self.assertNotIn("test-token", repr(result))

    def test_missing_credentials_and_invalid_endpoints_never_upload(self):
        for endpoint in ("http://portal.example", "https://user:password@portal.example",
                         "https:///missing-host", "https://portal.example?token=secret",
                         "https://portal.example/#fragment", "https://portal.example:bad"):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(self.scan(endpoint=endpoint).state, "error")
        for token in ("", "  ", "token\r\ninjected"):
            with self.subTest(token=token):
                self.assertEqual(self.scan(token=token).state, "error")
        self.assertEqual(self.scan(organization="").state, "error")
        self.assertEqual(self.scan(group="").state, "error")
        self.session.post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
