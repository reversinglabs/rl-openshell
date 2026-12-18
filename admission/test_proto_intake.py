import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "services/scripts/sync-protos.sh"
PROTOS = ("extension", "supervisor_middleware", "gateway_interceptor", "openshell",
          "sandbox", "datamodel", "options")


class ProtoIntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.services = root / "services"
        (self.services / "scripts").mkdir(parents=True)
        self.dest = self.services / "proto/openshell"
        self.dest.mkdir(parents=True)
        (root / "admission").mkdir()
        self.source = root / "source"
        (self.source / "proto").mkdir(parents=True)
        for name in PROTOS:
            (self.dest / f"{name}.proto").write_text("original")
            (self.source / "proto" / f"{name}.proto").write_text("updated")
        (self.dest / "SOURCE.txt").write_text("original source")
        shutil.copy(SCRIPT, self.services / "scripts/sync-protos.sh")
        self._executable(self.services / "scripts/gen-proto.sh", "exit 0\n")
        self.bin = root / "bin"
        self.bin.mkdir()
        self._executable(self.bin / "git", 'if [ "$1" = clone ]; then cp -R "$FIXTURE_SOURCE" "$7"; else echo commit; fi\n')
        self._executable(self.bin / "uv", 'echo "$*" >> "$SCAN_LOG"\nexit "$SCAN_RC"\n')
        self.log = root / "scans"

    def _executable(self, path, body):
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)

    def run_sync(self, rc=0):
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                   FIXTURE_SOURCE=str(self.source), SCAN_LOG=str(self.log), SCAN_RC=str(rc))
        return subprocess.run(["bash", str(self.services / "scripts/sync-protos.sh"), "v1"],
                              env=env, text=True, capture_output=True)

    def test_supported_manifest_passes_before_copy(self):
        (self.source / "package-lock.json").write_text("{}")
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("scan-dependencies", self.log.read_text())
        self.assertIn("package-lock.json", self.log.read_text())
        self.assertEqual((self.dest / "openshell.proto").read_text(), "updated")
        self.assertIn("unassessed", result.stderr)

    def test_failed_or_incomplete_scan_preserves_protos(self):
        (self.source / "requirements.txt").write_text("example==1\n")
        for code in (1, 2):
            with self.subTest(code=code):
                result = self.run_sync(code)
                self.assertEqual(result.returncode, code, result.stderr)
                for name in PROTOS:
                    self.assertEqual((self.dest / f"{name}.proto").read_text(), "original")
                self.assertEqual((self.dest / "SOURCE.txt").read_text(), "original source")

    def test_no_supported_manifest_reports_unassessed(self):
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("unassessed", result.stderr)
        self.assertFalse(self.log.exists())
        self.assertEqual((self.dest / "openshell.proto").read_text(), "updated")

    def test_failed_discovery_preserves_protos(self):
        self._executable(self.bin / "find", 'printf "%s\\0" "$FIXTURE_SOURCE/package.json"\nexit 1\n')
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())
        self.assertEqual((self.dest / "openshell.proto").read_text(), "original")
        self.assertEqual((self.dest / "SOURCE.txt").read_text(), "original source")

    def test_clone_isolated_from_git_configuration(self):
        self._executable(self.bin / "git", '''if [ "$1" = clone ]; then
  [ "$GIT_CONFIG_NOSYSTEM" = 1 ] && [ "$GIT_CONFIG_GLOBAL" = /dev/null ] &&
  [ "$GIT_ATTR_NOSYSTEM" = 1 ] && [ "$GIT_CONFIG_KEY_0" = core.hooksPath ] &&
  [ "$GIT_CONFIG_VALUE_0" = /dev/null ] || exit 9
  cp -R "$FIXTURE_SOURCE" "$7"
else echo commit; fi
''')
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
