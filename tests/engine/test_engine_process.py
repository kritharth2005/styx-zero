"""styx-engine as a process, the parts that need no root (feature 2 M0,
M3): exit codes, the single-instance lock, and refusing a bad config.

$RUNTIME_DIRECTORY points the lock at a private directory. The binary comes
from $STYX_ENGINE. A running engine needs root (a TUN device): those tests
are tests/netns/engine/test_engine_running.py (label "netns").
"""

import fcntl
import os
import socket
import stat
import subprocess
import tempfile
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

    def tearDown(self):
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

    def config(self, text="", mode=0o600, owner=None):
        path = os.path.join(self.tmp.name, "engine.conf")
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        if owner is not None:
            os.chown(path, owner, -1)
        return path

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

    def test_lock_held_exits_2(self):
        # The lock comes before the config (§8.1 step 3), so no config is
        # needed to see it refused.
        os.makedirs(self.rundir, mode=0o700)
        fd = os.open(os.path.join(self.rundir, "engine.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r = self.run_engine("--config", "/nonexistent/engine.conf")
        finally:
            os.close(fd)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("is held by another styx-engine", r.stderr)

    def test_runtime_directory_is_private(self):
        self.run_engine("--config", "/nonexistent/engine.conf")
        st = os.stat(self.rundir)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
        st = os.stat(os.path.join(self.rundir, "engine.lock"))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

    def test_missing_config_exits_2(self):
        r = self.run_engine("--config", os.path.join(self.tmp.name, "absent.conf"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("config: open:", r.stderr)

    def test_config_not_owned_by_root_exits_2(self):
        # §9.1. As root, the file is given to "nobody"; otherwise it is
        # already owned by a user other than root.
        path = self.config(owner=65534 if os.geteuid() == 0 else None)
        r = self.run_engine("--config", path)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("config: the file must be owned by uid 0", r.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "needs a root-owned file")
    def test_config_readable_by_others_exits_2(self):
        r = self.run_engine("--config", self.config(mode=0o644))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("must not be readable or writable by group or others", r.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "needs a root-owned file")
    def test_invalid_config_exits_2_and_names_the_line(self):
        r = self.run_engine("--config", self.config("[Interface]\nBogus = 1\n"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("config: line 2:", r.stderr)

    def test_unusable_runtime_directory_exits_1(self):
        blocker = os.path.join(self.tmp.name, "file")
        open(blocker, "w").close()
        r = self.run_engine("--config", "x", RUNTIME_DIRECTORY=os.path.join(blocker, "run"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("lock: mkdir:", r.stderr)


if __name__ == "__main__":
    unittest.main()
