import unittest
from unittest.mock import patch

from rl_admission.__main__ import run_revoke_command


class RevokeCommandTest(unittest.TestCase):
    @patch("rl_admission.__main__.subprocess.run")
    def test_event_values_remain_single_arguments(self, run):
        run_revoke_command("crane delete {reference}@sha256:{sha256}",
                           reference="image; touch /tmp/injected", sha256="abc")
        run.assert_called_once_with(["crane", "delete", "image; touch /tmp/injected@sha256:abc"])

    @patch("rl_admission.__main__.subprocess.run")
    def test_quoted_operator_arguments_are_preserved(self, run):
        run_revoke_command('ticket --message "Reason: {reason}"', reason="two words")
        run.assert_called_once_with(["ticket", "--message", "Reason: two words"])


if __name__ == "__main__":
    unittest.main()
