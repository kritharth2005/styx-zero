"""styx-engine as a process (feature 2 M0): exit codes, the single-instance
lock, READY=1 over $NOTIFY_SOCKET, signals and restart after a crash.

No root needed: $RUNTIME_DIRECTORY points the lock at a private directory.
The binary comes from $STYX_ENGINE.
"""

import os
import signal
import socket
import stat
import subprocess
import tempfile
import time
import unittest

ENGINE = os.environ.get("STYX_ENGINE", "")


class EngineProcessTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(ENGINE, "STYX_ENGINE is not set")
        self.tmp = tempfile.TemporaryDirectory(prefix="styx-engine-")
        self.rundir = os.path.join(self.tmp.name, "run")
        self.notify_path = os.path.join(self.tmp.name, "notify")
        self.notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.notify.bind(self.notify_path)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait()
        self.notify.close()
        self.tmp.cleanup()

    def env(self, **extra):
        env = dict(os.environ)
        env.update(RUNTIME_DIRECTORY=self.rundir, NOTIFY_SOCKET=self.notify_path)
        env.update(extra)
        return env

    def run_engine(self, *args, **env):
        return subprocess.run([ENGINE, *args], env=self.env(**env), capture_output=True,
                              text=True, timeout=10)

    def start(self):
        p = subprocess.Popen([ENGINE, "--config", "/nonexistent/engine.conf"], env=self.env(),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def wait_ready(self, p):
        self.notify.settimeout(5)
        try:
            msg = self.notify.recv(256)
        except socket.timeout:
            p.kill()
            out, err = p.communicate()
            self.fail(f"no READY=1 within 5 s; stderr: {err}")
        self.assertEqual(msg, b"READY=1")

    def stop(self, p, sig=signal.SIGTERM):
        t0 = time.monotonic()
        p.send_signal(sig)
        rc = p.wait(timeout=5)
        return rc, time.monotonic() - t0

    def test_usage_errors_exit_2(self):
        for args, msg in [((), "--config is required"),
                          (("--config",), "--config needs a value"),
                          (("--config", "x", "--bogus"), "unknown option --bogus"),
                          (("--config", "x", "extra"), "unexpected argument extra")]:
            r = self.run_engine(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(msg, r.stderr)
            self.assertIn("usage: styx-engine --config PATH", r.stderr)

    def test_help_and_version_exit_0(self):
        r = self.run_engine("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("usage: styx-engine", r.stdout)
        r = self.run_engine("--version")
        self.assertEqual(r.returncode, 0)
        self.assertRegex(r.stdout, r"^styx-engine \d+\.\d+\.\d+\n$")

    def test_ready_then_sigterm_exits_0(self):
        p = self.start()
        self.wait_ready(p)
        st = os.stat(self.rundir)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
        st = os.stat(os.path.join(self.rundir, "engine.lock"))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        rc, took = self.stop(p)
        err = p.stderr.read()
        self.assertEqual(rc, 0, err)
        self.assertLess(took, 1.0)
        self.assertIn("ready", err)
        self.assertIn("stopping on SIGTERM", err)

    def test_sigint_exits_0(self):
        p = self.start()
        self.wait_ready(p)
        rc, _ = self.stop(p, signal.SIGINT)
        self.assertEqual(rc, 0)

    def test_sighup_is_ignored(self):
        p = self.start()
        self.wait_ready(p)
        p.send_signal(signal.SIGHUP)
        time.sleep(0.2)
        self.assertIsNone(p.poll(), "SIGHUP stopped the engine")
        rc, _ = self.stop(p)
        self.assertEqual(rc, 0)
        self.assertIn("SIGHUP ignored", p.stderr.read())

    def test_second_instance_exits_2(self):
        p = self.start()
        self.wait_ready(p)
        r = self.run_engine("--config", "/nonexistent/engine.conf")
        self.assertEqual(r.returncode, 2)
        self.assertIn("is held by another styx-engine", r.stderr)
        self.assertIsNone(p.poll())
        self.stop(p)

    def test_restart_after_sigkill(self):
        # Crash-only (§8.2): a killed engine leaves nothing that stops the
        # next start; the kernel drops the flock with the process.
        p = self.start()
        self.wait_ready(p)
        p.kill()
        p.wait()
        q = self.start()
        self.wait_ready(q)
        rc, _ = self.stop(q)
        self.assertEqual(rc, 0)

    def test_control_thread_is_named(self):
        p = self.start()
        self.wait_ready(p)
        with open(f"/proc/{p.pid}/comm") as f:
            self.assertEqual(f.read().strip(), "styx-ctl")
        self.stop(p)

    def test_unreachable_notify_socket_exits_1(self):
        r = self.run_engine("--config", "x",
                            NOTIFY_SOCKET=os.path.join(self.tmp.name, "nobody-listens"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("notify: sendto:", r.stderr)

    def test_unusable_runtime_directory_exits_1(self):
        blocker = os.path.join(self.tmp.name, "file")
        open(blocker, "w").close()
        r = self.run_engine("--config", "x", RUNTIME_DIRECTORY=os.path.join(blocker, "run"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("lock: mkdir:", r.stderr)


if __name__ == "__main__":
    unittest.main()
