import contextlib
import io
import subprocess
import unittest
from unittest.mock import patch

from rl_admission import release_intake


class ReleaseIntakeTests(unittest.TestCase):
    def test_retired_wrapper_rejects_release_without_running_commands(self):
        with patch("sys.argv", ["release_intake", "--", "release-tool", "publish"]), \
             patch.object(subprocess, "run") as run, \
             contextlib.redirect_stderr(io.StringIO()) as output:
            result = release_intake.main()
        self.assertEqual(result, 2)
        run.assert_not_called()
        self.assertIn("retired", output.getvalue())
        self.assertIn("DEPENDENCY_INPUTS", output.getvalue())


if __name__ == "__main__":
    unittest.main()
