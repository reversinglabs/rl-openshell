import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rl_admission.quarantine import promote_artifact, stage_artifact


class QuarantineTests(unittest.TestCase):
    def test_stage_and_promote(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"artifact")
            staged, digest = stage_artifact(source, root)
            self.assertEqual(digest, hashlib.sha256(b"artifact").hexdigest())
            source.write_bytes(b"changed")
            destination = root / "destination"
            destination.write_bytes(b"previous")
            promote_artifact(staged, destination, digest)
            self.assertEqual(destination.read_bytes(), b"artifact")

    def test_mutation_and_failure_preserve_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"artifact")
            staged, digest = stage_artifact(source, root)
            destination = root / "destination"
            destination.write_bytes(b"previous")
            staged.chmod(0o600)
            staged.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                promote_artifact(staged, destination, digest)
            self.assertEqual(destination.read_bytes(), b"previous")
            staged.write_bytes(b"artifact")
            with patch("rl_admission.quarantine.os.replace", side_effect=OSError("failure")):
                with self.assertRaises(OSError):
                    promote_artifact(staged, destination, digest)
            self.assertEqual(destination.read_bytes(), b"previous")

    def test_symlink_substitution_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"artifact")
            staged, digest = stage_artifact(source, root)
            staged.unlink()
            staged.symlink_to(source)
            destination = root / "destination"
            destination.write_bytes(b"previous")
            with self.assertRaises(OSError):
                promote_artifact(staged, destination, digest)
            self.assertEqual(destination.read_bytes(), b"previous")


if __name__ == "__main__":
    unittest.main()
