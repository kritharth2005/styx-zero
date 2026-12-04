"""styx-engine running (feature 2 M0 behaviour, M3 start path): READY=1,
signals, restart after SIGKILL, thread names, and the notify failure.

Needs root: each test runs the engine with a real config in a network
namespace of its own (`ip netns`), where it creates its TUN device and binds
its sockets. ctest label "netns". The binary comes from $STYX_ENGINE.
"""

import os
import signal
import socket
import subprocess
import tempfile
import time
import unittest

ENGINE = os.environ.get("STYX_ENGINE", "")


def wg_key():
    return subprocess.run(["wg", "genkey"], capture_output=True, text=True,
                          check=True).stdout.strip()


def wg_pub(key):
    return subprocess.run(["wg", "pubkey"], input=key + "\n", capture_output=True, text=True,
                          check=True).stdout.strip()


@unittest.skipUnless(os.geteuid() == 0, "needs root (network namespace, TUN device)")
class EngineRunningTest(unittest.TestCase):
    WORKERS = 2

    def setUp(self):
        self.assertTrue(ENGINE, "STYX_ENGINE is not set")
        self.tmp = tempfile.TemporaryDirectory(prefix="styx-engine-run-")
        self.ns = f"styxp{os.getpid() % 100000}"
        subprocess.run(["ip", "netns", "add", self.ns], check=True)
        subprocess.run(["ip", "netns", "exec", self.ns, "ip", "link", "set", "lo", "up"],
                       check=True)
        self.rundir = os.path.join(self.tmp.name, "run")
        self.notify_path = os.path.join(self.tmp.name, "notify")
        self.notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.notify.bind(self.notify_path)
        self.conf = os.path.join(self.tmp.name, "engine.conf")
        with open(self.conf, "w") as f:
            f.write(f"[Interface]\nPrivateKey = {wg_key()}\nListenPort = 51820\n\n"
                    f"[Peer]\nPublicKey = {wg_pub(wg_key())}\nAllowedIPs = 10.98.0.2/32\n"
                    f"Endpoint = 192.0.2.99:51820\n\n"
                    f"[Styx]\nInterfaceName = styxp0\nWorkers = {self.WORKERS}\n")
        os.chmod(self.conf, 0o600)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait()
        self.notify.close()
        subprocess.run(["ip", "netns", "del", self.ns], check=False)
        self.tmp.cleanup()

    def env(self, **extra):
        env = dict(os.environ)
        env.update(RUNTIME_DIRECTORY=self.rundir, NOTIFY_SOCKET=self.notify_path)
        env.update(extra)
        return env

    def cmd(self):
        return ["ip", "netns", "exec", self.ns, ENGINE, "--config", self.conf]

    def start(self):
        # `ip netns exec` execs the engine: the pid is the engine's.
        p = subprocess.Popen(self.cmd(), env=self.env(), stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def wait_ready(self, p):
        self.notify.settimeout(10)
        try:
            msg = self.notify.recv(256)
        except socket.timeout:
            p.kill()
            _, err = p.communicate()
            self.fail(f"no READY=1 within 10 s; stderr: {err}")
        self.assertEqual(msg, b"READY=1")

    def stop(self, p, sig=signal.SIGTERM):
        t0 = time.monotonic()
        p.send_signal(sig)
        rc = p.wait(timeout=5)
        return rc, time.monotonic() - t0

    def test_ready_then_sigterm_exits_0(self):
        p = self.start()
        self.wait_ready(p)
        rc, took = self.stop(p)
        err = p.stderr.read()
        self.assertEqual(rc, 0, err)
        self.assertLess(took, 1.0)
        for line in ("reconcile: tun-not-held", "ready", "stopping on SIGTERM", " summary"):
            self.assertIn(line, err)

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
        r = subprocess.run(self.cmd(), env=self.env(), capture_output=True, text=True,
                           timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn("is held by another styx-engine", r.stderr)
        self.assertIsNone(p.poll())
        self.stop(p)

    def test_restart_after_sigkill(self):
        # Crash-only (§8.2): a killed engine leaves nothing that stops the
        # next start (the kernel drops the flock and the TUN queues).
        p = self.start()
        self.wait_ready(p)
        p.kill()
        p.wait()
        q = self.start()
        self.wait_ready(q)
        rc, _ = self.stop(q)
        self.assertEqual(rc, 0)

    def test_threads_are_named(self):
        # §1: styx-ctl (the main thread), styx-hs, and one styx-w<i> per worker.
        p = self.start()
        self.wait_ready(p)
        names = []
        for tid in sorted(os.listdir(f"/proc/{p.pid}/task"), key=int):
            with open(f"/proc/{p.pid}/task/{tid}/comm") as f:
                names.append(f.read().strip())
        self.assertEqual(names[0], "styx-ctl")
        self.assertIn("styx-hs", names)
        for i in range(self.WORKERS):
            self.assertIn(f"styx-w{i}", names)
        self.stop(p)

    def test_unreachable_notify_socket_exits_1(self):
        r = subprocess.run(self.cmd(),
                           env=self.env(NOTIFY_SOCKET=os.path.join(self.tmp.name, "nobody")),
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 1)
        self.assertIn("notify: sendto:", r.stderr)


if __name__ == "__main__":
    unittest.main()
