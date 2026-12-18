import contextlib
import io
import unittest
from unittest.mock import patch

from rl_admission.__main__ import main


class ProtectCommandTests(unittest.TestCase):
    def run_cli(self, subject, returncode):
        with patch('sys.argv', ['rl_admission', 'scan-dependencies', subject]), \
             patch('rl_admission.__main__.subprocess.run') as run, \
             contextlib.redirect_stdout(io.StringIO()):
            run.return_value.returncode = returncode
            with self.assertRaises(SystemExit) as result:
                main()
        return result.exception.code, run.call_args.args[0]

    def test_pass_runs_community_scan_without_shell(self):
        code, command = self.run_cli('requirements.txt', 0)
        self.assertEqual(code, 0)
        self.assertEqual(command, ['rl-protect', 'scan', 'requirements.txt', '--connection-id',
                                   'default', '--profile', 'hardened', '--return-status'])

    def test_incomplete_is_not_pass(self):
        code, _ = self.run_cli('pkg:pypi/defusedxml@0.7.1', 2)
        self.assertEqual(code, 2)

    def test_non_pass_and_unavailable_are_not_pass(self):
        code, _ = self.run_cli('requirements.txt', 1)
        self.assertEqual(code, 1)
        with patch('sys.argv', ['rl_admission', 'scan-dependencies', 'requirements.txt']), \
             patch('rl_admission.__main__.subprocess.run', side_effect=FileNotFoundError), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
