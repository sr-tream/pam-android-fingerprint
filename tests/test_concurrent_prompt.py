"""Race the phone helper against a password prompt in a private confdir.

The application, line_conversation.c, talks to its "agent" over one socket like
a socket-activated Polkit helper. The phone and password checks are scripts; no real authentication
files, passwords, phones, failure counters or root privileges are used.
"""
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
STACK = "auth [success=3 conv_err=die default=ignore] "


@unittest.skipUnless(shutil.which("cc") and Path("/usr/lib/security/pam_exec.so").exists(),
                     "C compiler and Arch Linux-PAM modules required")
class ConcurrentPromptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="pam-concurrent-build-")
        cls.addClassCleanup(cls.build.cleanup)
        cls.probe = Path(cls.build.name, "probe")
        cls.module = Path(cls.build.name, "module.so")
        strict = ["cc", "-O2", "-Wall", "-Wextra", "-Werror"]
        for command in (
                [*strict, str(ROOT / "tests/line_conversation.c"), "-o", str(cls.probe), "-lpam"],
                [*strict, "-fPIC", "-shared", str(ROOT / "Desktop/pam_android_fingerprint.c"),
                 "-o", str(cls.module), "-lpam"]):
            subprocess.run(command, check=True, capture_output=True, timeout=60)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pam-concurrent-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)

    def script(self, name, body):
        path = self.base / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)
        return path

    def start(self, phone):
        """phone: shell body. Password modules accept only 'right'."""
        helper = self.script("phone", f"echo $$ > {self.base}/pid\n" + phone)
        check = self.script("check", f"touch {self.base}/checked\n"
                                     "[ \"$(tr -d '\\0')\" = right ]\n")
        failed = self.script("failed", f"touch {self.base}/authfail\nexit 1\n")
        (self.base / "race").write_text(
            f"{STACK}{self.module} {helper} authenticate\n"
            "auth [success=2 default=ignore] pam_deny.so\n"
            f"auth [success=1 default=bad] pam_exec.so quiet expose_authtok {check}\n"
            f"auth [default=die] pam_exec.so quiet {failed}\n"
            "auth required pam_permit.so\n"
            "account required pam_permit.so\n")
        self.agent, remote = socket.socketpair()
        self.addCleanup(self.agent.close)
        self.agent.settimeout(10)
        self.replies = self.agent.makefile("rb")
        self.addCleanup(self.replies.close)
        with remote:
            process = subprocess.Popen(
                [str(self.probe), "race", "fixture-user", str(self.base)],
                stdin=remote, stdout=remote, stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop, process)
        self.agent.sendall(b"cookie\n")
        self.assertEqual(self.replies.readline(), b"PROMPT Password: \n")
        self.started = time.monotonic()
        return process

    def finish(self, process, password):
        """Answer the prompt (None closes the dialog); return the exit status."""
        if password is None:
            self.agent.shutdown(socket.SHUT_WR)
        else:
            self.agent.sendall(password.encode() + b"\n")
        status = process.wait(timeout=10)
        self.assertEqual(self.replies.readline(), b"FAILURE\n" if status else b"SUCCESS\n")
        return status

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.kill()
        process.wait()

    def wait_for(self, name):
        deadline = time.monotonic() + 5
        while not (self.base / name).exists() or not (self.base / name).read_text():
            self.assertLess(time.monotonic(), deadline, f"{name} never appeared")
            time.sleep(0.01)
        return (self.base / name).read_text()

    def assert_phone_gone(self):
        pid = self.wait_for("pid").strip()
        deadline = time.monotonic() + 3
        while Path("/proc", pid).exists():
            self.assertLess(time.monotonic(), deadline, "Phone helper outlived the attempt")
            time.sleep(0.01)

    # Waits like a real phone request; records a graceful withdrawal.
    WAITING = ("trap 'echo yes > \"${0%/*}/withdrawn\"; kill $!; exit 1' TERM\n"
               "sleep 20 & echo yes > \"${0%/*}/armed\"\nwait\n")

    def test_password_does_not_wait_for_the_phone(self):
        process = self.start(self.WAITING)
        self.wait_for("armed")
        self.assertEqual(self.finish(process, "right"), 0)
        self.assertLess(time.monotonic() - self.started, 5)
        self.assertTrue((self.base / "checked").exists())
        self.assert_phone_gone()

    def test_password_withdraws_the_phone_request(self):
        process = self.start(self.WAITING)
        self.wait_for("armed")
        self.assertEqual(self.finish(process, "right"), 0)
        self.assertEqual(self.wait_for("withdrawn"), "yes\n")

    def test_wrong_password_is_rejected_and_counted(self):
        process = self.start(self.WAITING)
        self.wait_for("armed")
        self.assertEqual(self.finish(process, "wrong"), 1)
        self.assertTrue((self.base / "authfail").exists())
        self.assert_phone_gone()

    def test_empty_password_is_not_success(self):
        process = self.start(self.WAITING)
        self.assertEqual(self.finish(process, ""), 1)

    def test_phone_success_closes_an_open_prompt(self):
        process = self.start("sleep 0.3\nexit 0\n")
        self.assertEqual(process.wait(timeout=10), 0)  # The agent never answers.
        self.assertEqual(self.replies.readline(), b"SUCCESS\n")
        self.assertFalse((self.base / "checked").exists())
        self.assertFalse((self.base / "authfail").exists())

    def test_failed_phone_keeps_the_prompt_open(self):
        for ending in ("exit 1\n", "kill -KILL $$\n"):
            with self.subTest(ending=ending):
                process = self.start(ending)
                time.sleep(0.5)
                self.assertIsNone(process.poll())
                self.assertEqual(self.finish(process, "right"), 0)

    def test_closed_dialog_ends_without_a_counted_failure(self):
        process = self.start(self.WAITING)
        self.wait_for("armed")
        self.assertEqual(self.finish(process, None), 1)
        self.assertLess(time.monotonic() - self.started, 5)
        self.assertFalse((self.base / "checked").exists())
        self.assertFalse((self.base / "authfail").exists())
        self.assert_phone_gone()

    def test_closed_dialog_wins_over_simultaneous_approval(self):
        process = self.start(f"while [ ! -e {self.base}/approve ]; do sleep 0.01; done\nexit 0\n")
        pid = self.wait_for("pid").strip()
        process.send_signal(signal.SIGSTOP)  # Both results arrive before the caller looks.
        self.agent.shutdown(socket.SHUT_WR)
        (self.base / "approve").touch()
        deadline = time.monotonic() + 5
        while "State:\tZ" not in Path("/proc", pid, "status").read_text():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        time.sleep(0.2)
        process.send_signal(signal.SIGCONT)
        self.assertEqual(process.wait(timeout=10), 1)
        self.assertFalse((self.base / "authfail").exists())

    def test_slow_withdrawal_is_not_cut_short(self):
        process = self.start(self.WAITING.replace("trap '", "trap 'sleep 2; "))
        self.wait_for("armed")
        self.assertEqual(self.finish(process, "right"), 0)
        self.assertEqual(self.wait_for("withdrawn"), "yes\n")

    def test_killed_caller_cancels_the_phone(self):
        process = self.start(self.WAITING)
        self.wait_for("armed")
        process.kill()
        self.assert_phone_gone()

    def test_helper_receives_only_its_pam_context(self):
        process = self.start(f"env > {self.base}/context\nexit 0\n")
        self.assertEqual(process.wait(timeout=10), 0)
        context = set((self.base / "context").read_text().splitlines())
        self.assertLessEqual({"PAM_TYPE=auth", "PAM_USER=fixture-user", "PAM_SERVICE=race",
                              "PAM_RHOST="}, context)
        self.assertFalse(any(line.startswith("HOME=") for line in context))

    def test_shipped_profile_jumps_only_over_password_modules(self):
        lines = [line for line in (ROOT / "examples/pam.d/polkit-1").read_text().splitlines()
                 if line.lstrip("-").startswith("auth")]
        index = next(i for i, line in enumerate(lines) if "pam_android_fingerprint.so" in line)
        self.assertTrue(lines[index].startswith(STACK))
        self.assertIn("pam_faillock.so preauth", lines[index - 1])
        self.assertIn("pam_systemd_home.so", lines[index + 1])
        self.assertIn("pam_unix.so try_first_pass", lines[index + 2])
        self.assertIn("pam_faillock.so authfail", lines[index + 3])
        self.assertIn("pam_faillock.so authsucc", "\n".join(lines[index + 4:]))


if __name__ == "__main__":
    unittest.main()
