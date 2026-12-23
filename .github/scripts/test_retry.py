"""Tests for scripts/retry.sh, which tries a download again.

They run the real script. `timeout` is a stand-in that notes how it was called and runs the
command, so they need none on the machine. Ctrl-C is typed into a real pseudo-terminal, which
sends the signal to every process in the foreground, as a person's terminal does.
"""

import contextlib
import os
import pty
import select
import signal
import subprocess
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path

RETRY = Path(__file__).resolve().parent.parent.parent / "scripts/retry.sh"
# A limit on the waits for a condition, so that a failure ends the test.
DEADLINE = 30

TIMEOUT = """#!/usr/bin/env bash
echo "$1 $2" >> "$STUB/limits"
shift 2
exec "$@"
"""
# Fails as many times as the file `failures` says, then succeeds.
FLAKY = """#!/usr/bin/env bash
echo try >> "$STUB/tries"
[ "$(wc -l < "$STUB/tries")" -gt "$(cat "$STUB/failures")" ] || exit 7
"""
# Never ends by itself. Its argument, if not empty, is the status it exits with when
# interrupted; otherwise the signal kills it. In Python, to block the signal and then wait
# for it: a shell can lose one that arrives while it starts its next command.
STUCK = """#!/usr/bin/env python3
import os, signal, sys
from pathlib import Path

stub = Path(os.environ["STUB"])
handled = sys.argv[1] != ""
if handled:
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGINT])
else:
    signal.signal(signal.SIGINT, signal.SIG_DFL)
with (stub / "tries").open("a") as tries:
    print("try", file=tries)
(stub / "pid.new").write_text(str(os.getpid()))
(stub / "pid.new").rename(stub / "pid")
if handled:
    signal.sigwait([signal.SIGINT])
    sys.exit(int(sys.argv[1]))
while True:
    signal.pause()
"""
CALLERS = {
    "set -e": 'set -e\n"$@"\necho > "$STUB/continued"\n',
    "a failure handler": 'set -e\n"$@" || exit 1\necho > "$STUB/continued"\n',
}


class RetryTest(unittest.TestCase):
    """Three tries, a time limit in CI only, and Ctrl-C ends it all."""

    def setUp(self) -> None:
        """Make the stand-ins."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.stub = Path(directory.name)
        (self.stub / "bin").mkdir()
        for name, content in (("timeout", TIMEOUT), ("flaky", FLAKY), ("stuck", STUCK)):
            file = self.stub / "bin" / name
            file.write_text(content)
            file.chmod(0o755)
        self.addCleanup(self.end_stuck)
        # A job that a script starts in the background ignores Ctrl-C, and its children
        # would too.
        inherited = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, inherited)

    def end_stuck(self) -> None:
        """End a command that a failed test left running."""
        file = self.stub / "pid"
        if file.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(file.read_text()), signal.SIGKILL)

    def environment(self, *, ci: bool) -> dict[str, str]:
        """Return the environment of the script, on a CI runner or not."""
        env = {
            "PATH": f"{self.stub}/bin:{os.environ['PATH']}",
            "STUB": str(self.stub),
            "WARDEN_RETRY_DELAY": "0",
        }
        if ci:
            env["GITHUB_ACTIONS"] = "true"
        return env

    def tries(self) -> int:
        """Return how often the command ran."""
        return len((self.stub / "tries").read_text().splitlines())

    def run_flaky(self, failures: int, *, ci: bool) -> subprocess.CompletedProcess[str]:
        """Run a command that fails `failures` times."""
        (self.stub / "failures").write_text(str(failures))
        return subprocess.run(
            [str(RETRY), "42", "flaky"],
            env=self.environment(ci=ci),
            capture_output=True,
            text=True,
            check=False,
            timeout=DEADLINE,
        )

    def test_a_try_has_a_time_limit_in_ci_only(self) -> None:
        """Elsewhere a slow line may take as long as it needs."""
        for ci, limits in ((False, None), (True, "--kill-after=10 42\n")):
            with self.subTest(ci=ci):
                (self.stub / "limits").unlink(missing_ok=True)
                result = self.run_flaky(0, ci=ci)
                self.assertEqual(result.returncode, 0, result.stderr)
                file = self.stub / "limits"
                self.assertEqual(file.read_text() if file.exists() else None, limits)

    def test_a_command_is_tried_three_times(self) -> None:
        """The status of the last try is the status of the script."""
        for ci in (False, True):
            for failures, status, tries in ((1, 0, 2), (99, 7, 3)):
                with self.subTest(ci=ci, failures=failures):
                    (self.stub / "tries").unlink(missing_ok=True)
                    result = self.run_flaky(failures, ci=ci)
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual(self.tries(), tries)

    def wait_for(self, condition: Callable[[], bool], terminal: int | None = None) -> None:
        """Wait until `condition` holds, reading what the terminal shows meanwhile."""
        end = time.monotonic() + DEADLINE
        while not condition():
            self.assertLess(time.monotonic(), end, "the condition never held")
            readable = select.select([] if terminal is None else [terminal], [], [], 0.02)[0]
            if readable:
                try:
                    os.read(readable[0], 4096)
                except OSError:
                    # Linux reports a terminal that nothing holds open as an error.
                    terminal = None

    def interrupt(self, caller: str, on_int: str, *, ci: bool) -> int:
        """Type Ctrl-C during a try; return the exit status of the caller."""
        for name in ("tries", "pid", "continued"):
            (self.stub / name).unlink(missing_ok=True)
        command = ["bash", "-c", caller, "caller", str(RETRY), "42", "stuck", on_int]
        env = self.environment(ci=ci)
        pid, terminal = pty.fork()
        if pid == 0:
            os.execvpe(command[0], command, env)  # noqa: S606 - no shell is wanted
        ended: list[int] = []

        def exited() -> bool:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                ended.append(status)
            return bool(ended)

        try:
            self.wait_for((self.stub / "pid").exists, terminal)
            os.write(terminal, b"\x03")
            self.wait_for(exited, terminal)
        finally:
            if not ended:
                os.killpg(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            os.close(terminal)
        return os.waitstatus_to_exitcode(ended[0])

    def test_ctrl_c_ends_the_script_and_its_caller(self) -> None:
        """No second try, whatever the command does with the signal."""
        # Nothing, fail, or succeed: a CI try never gets the signal from the terminal.
        cases = [(False, on_int) for on_int in ("", "1", "0")] + [(True, "")]
        for caller, script in CALLERS.items():
            for ci, on_int in cases:
                with self.subTest(caller=caller, ci=ci, on_int=on_int):
                    status = self.interrupt(script, on_int, ci=ci)
                    self.assertNotEqual(status, 0)
                    self.assertEqual(self.tries(), 1)
                    self.assertFalse((self.stub / "continued").exists())

    def test_a_signal_to_the_script_ends_the_command_of_a_limited_try(self) -> None:
        """`timeout` has a process group of its own, so the script passes the signal on."""
        for sent in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sent.name):
                for name in ("tries", "pid"):
                    (self.stub / name).unlink(missing_ok=True)
                process = subprocess.Popen(
                    [str(RETRY), "42", "stuck", ""],
                    env=self.environment(ci=True),
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                try:
                    self.wait_for((self.stub / "pid").exists)
                    process.send_signal(sent)
                    self.assertEqual(process.wait(DEADLINE), 130)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int((self.stub / "pid").read_text()), 0)
                    self.assertEqual(self.tries(), 1)
                finally:
                    self.end_stuck()
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()


if __name__ == "__main__":
    unittest.main()
