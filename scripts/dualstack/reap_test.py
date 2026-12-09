#!/usr/bin/env python3
import os
import signal
import subprocess
import sys
import unittest
from unittest.mock import patch

import reap


class ReapTest(unittest.TestCase):
    def test_launcher_phase_can_reap_only_through_the_fixed_wrapper(self):
        argv = ["/mnt/reap.py", "23", "456", "abort"]
        env = {"BYWAY_IPV6_LAB": "disposable-qemu", "BYWAY_DUALSTACK_PHASE": "launch-v4"}
        with (patch.object(sys, "argv", argv), patch.dict(os.environ, env, clear=True),
              patch.object(reap.os, "geteuid", return_value=0),
              patch.object(reap.os, "getppid", return_value=22),
              patch.object(reap, "reapable", return_value=0) as run):
            for phase in ("launch-v4", "launch-v7", "launch-v8"):
                with self.subTest(phase=phase), patch.dict(os.environ, {"BYWAY_DUALSTACK_PHASE": phase}):
                    argv[3] = "abort"
                    self.assertEqual(reap.main(), 0)
                    run.assert_called_once_with(23, 456, 22, True)
                    run.reset_mock()
                    argv[3] = "finish"
                    self.assertEqual(reap.main(), 0)
                    run.assert_called_once_with(23, 456, 22, False)
                    run.reset_mock()
            for phase in ("unknown", "launch-v80", "launch-v8-extra"):
                with self.subTest(phase=phase), patch.dict(os.environ, {"BYWAY_DUALSTACK_PHASE": phase}), patch("sys.stderr"):
                    self.assertEqual(reap.main(), 2)
                run.assert_not_called()

    def child(self, code, stdin=None):
        proc = subprocess.Popen([sys.executable, "-c", code], stdin=stdin,
                                stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        if proc.stdin is not None:
            self.addCleanup(proc.stdin.close)

        def finish():
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=2)

        self.addCleanup(finish)
        self.assertEqual(proc.stdout.readline(), "ready\n")
        parent, start = reap.identity(proc.pid)
        self.assertEqual(parent, os.getpid())
        return proc, start

    def test_cooperative_exit_keeps_exact_status(self):
        proc, start = self.child("import sys; print('ready', flush=True); sys.stdin.read()",
                                 stdin=subprocess.PIPE)
        proc.stdin.close()
        self.assertEqual(reap.reapable(proc.pid, start, os.getpid(), False), 0)
        self.assertEqual(proc.wait(timeout=2), 0)

    def test_stalled_finish_is_never_success(self):
        proc, start = self.child("import signal\n"
                                 "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                                 "print('ready', flush=True)\n"
                                 "while True: signal.pause()")
        self.assertEqual(reap.reapable(proc.pid, start, os.getpid(), False, 10, 100), 1)
        self.assertEqual(proc.wait(timeout=2), -signal.SIGKILL)

    def test_abort_reaps_owned_child_without_grace(self):
        proc, start = self.child("import signal; print('ready', flush=True); signal.pause()")
        self.assertEqual(reap.reapable(proc.pid, start, os.getpid(), True), 0)
        self.assertEqual(proc.wait(timeout=2), -signal.SIGTERM)

    def test_mismatch_and_unconfirmed_exit_refuse_wait(self):
        proc, start = self.child("import signal; print('ready', flush=True); signal.pause()")
        with patch.object(reap.signal, "pidfd_send_signal") as send:
            with self.assertRaisesRegex(RuntimeError, "not the original"):
                reap.reapable(proc.pid, start + 1, os.getpid(), True)
            send.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "still not ready"):
                reap.reapable(proc.pid, start, os.getpid(), True, escalation_ms=10)
            self.assertEqual([call.args[1] for call in send.call_args_list],
                             [signal.SIGTERM, signal.SIGKILL])
        self.assertIsNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
