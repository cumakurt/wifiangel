import subprocess
import unittest
from unittest.mock import MagicMock, patch

from adapters.system_tools import CommandRunner, terminate_process


class CommandRunnerTests(unittest.TestCase):
    def test_dry_run_does_not_execute_command(self):
        runner = CommandRunner(dry_run=True)

        result = runner.run(["definitely-not-a-real-command"])

        self.assertTrue(result.ok)
        self.assertTrue(result.dry_run)
        self.assertEqual(result.args, ("definitely-not-a-real-command",))

    def test_string_commands_are_split_safely(self):
        runner = CommandRunner(dry_run=True)

        result = runner.run("iwconfig wlan0 channel 6")

        self.assertEqual(result.args, ("iwconfig", "wlan0", "channel", "6"))

    def test_set_wireless_channel_prefers_iw(self):
        runner = CommandRunner(dry_run=True)
        result = runner.set_wireless_channel("wlan0mon", 36)
        self.assertTrue(result.ok)
        self.assertEqual(result.args, ("iw", "dev", "wlan0mon", "set", "channel", "36"))

    def test_only_owned_children_are_stopped(self):
        runner = CommandRunner()
        with (
            patch("adapters.system_tools.runner.subprocess.Popen") as spawn,
            patch.object(runner, "run") as run,
        ):
            child = spawn.return_value
            child.args = ["example"]
            child.poll.return_value = None
            runner.popen(["example"])
            runner.kill_processes(["other"])
            child.terminate.assert_not_called()
            child.poll.side_effect = [None, None, 0]
            runner.kill_processes(["example"])
            child.terminate.assert_called_once()
            run.assert_not_called()

    def test_terminate_process_skips_none_and_exited(self):
        terminate_process(None)
        proc = MagicMock()
        proc.poll.return_value = 0
        terminate_process(proc)
        proc.terminate.assert_not_called()

    def test_terminate_process_kills_after_timeout(self):
        proc = MagicMock()
        proc.poll.return_value = None
        proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="x", timeout=2), None]
        terminate_process(proc, timeout=0.01)
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()


class CommandRunnerStdinTests(unittest.TestCase):
    def test_run_uses_devnull_stdin_when_no_input(self):
        runner = CommandRunner(dry_run=False)
        with patch("adapters.system_tools.runner.subprocess.run") as mocked:
            mocked.return_value = subprocess.CompletedProcess(
                args=["true"], returncode=0, stdout="", stderr=""
            )
            runner.run(["true"])
            kwargs = mocked.call_args.kwargs
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
            self.assertNotIn("input", kwargs)

    def test_run_passes_input_without_stdin(self):
        runner = CommandRunner(dry_run=False)
        with patch("adapters.system_tools.runner.subprocess.run") as mocked:
            mocked.return_value = subprocess.CompletedProcess(
                args=["cat"], returncode=0, stdout="", stderr=""
            )
            runner.run(["cat"], input="rules")
            kwargs = mocked.call_args.kwargs
            self.assertEqual(kwargs["input"], "rules")
            self.assertNotIn("stdin", kwargs)


if __name__ == "__main__":
    unittest.main()
