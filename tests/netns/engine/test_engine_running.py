"""styx-engine running (feature 2 M0 behaviour, M3 start path, M4): READY=1,
WATCHDOG=1, signals, restart after SIGKILL, thread names, the notify
failure, and startup fault injection.

Needs root: each test runs the engine with a real config in a network
namespace of its own (`ip netns`), where it creates its TUN device and binds
its sockets. ctest label "netns". The binary comes from $STYX_ENGINE; the
fault-injection test runs $STYX_ENGINE_TESTHOOKS (decision 0025).
"""

import ctypes
import os
import re
import resource
import signal
import socket
import subprocess
import tempfile
import time
import unittest

ENGINE = os.environ.get("STYX_ENGINE", "")
TESTHOOKS = os.environ.get("STYX_ENGINE_TESTHOOKS", "")

# §8.1: a failed start names its step. The I/O step (7) names its part:
# tun, udp or steering; "control" is the control loop's own timer and epoll,
# made just before the threads start.
# Feature 4 §2.1, §2.2: startup calls whose failure turns an offload off
# instead of stopping the engine.
FALLBACK_CALLS = ("ioctl TUNSETOFFLOAD uso", "ioctl TUNSETOFFLOAD tso", "setsockopt UDP_SEGMENT",
                  "setsockopt UDP_GRO")

STEP = re.compile(r"^styx-engine: (signals|thread name|lock|config|allocate|tun|udp|steering|"
                  r"reconcile|control|threads|notify): ", re.M)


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

    def cmd(self, binary=None, extra=()):
        return ["ip", "netns", "exec", self.ns, binary or ENGINE, "--config", self.conf, *extra]

    def start(self, binary=None, extra=()):
        # `ip netns exec` execs the engine: the pid is the engine's.
        p = subprocess.Popen(self.cmd(binary, extra), env=self.env(), stdout=subprocess.PIPE,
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

    def test_watchdog_once_a_second(self):
        # §8.3: WATCHDOG=1 after each passing liveness check, once a second.
        p = self.start()
        self.wait_ready(p)
        self.notify.settimeout(0.2)
        got = []
        end = time.monotonic() + 3.5
        while time.monotonic() < end:
            try:
                got.append(self.notify.recv(256))
            except socket.timeout:
                pass
        self.assertIn(len(got), (3, 4), got)
        self.assertTrue(all(m == b"WATCHDOG=1" for m in got), got)
        rc, _ = self.stop(p)
        self.assertEqual(rc, 0)

    def ready_or_exit(self, p, seconds=10):
        """True once READY=1 arrives; False if the process exits first."""
        self.notify.settimeout(0.05)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                if self.notify.recv(256) == b"READY=1":
                    return True
            except socket.timeout:
                pass
            if p.poll() is not None:
                return False
        p.kill()
        self.fail("neither READY=1 nor an exit within 10 s")

    def test_each_startup_call_failed_in_turn(self):
        # §12 M4: each system call of the start path, failed in turn, gives
        # exit code 1 or 2 and a message naming the step, and the next
        # normal start succeeds. Call N of the fault-point build fails with
        # EIO; the first N that reaches READY is past the start path.
        self.assertTrue(TESTHOOKS, "STYX_ENGINE_TESTHOOKS is not set")
        failed = []
        fell_back = []
        for n in range(1, 1000):
            p = self.start(TESTHOOKS, ("--test-fail-call", str(n)))
            if self.ready_or_exit(p):
                rc, _ = self.stop(p)
                err = p.stderr.read()
                self.assertEqual(rc, 0, f"call {n}: {err}")
                # Feature 4 §2: an offload probe that fails turns that
                # offload off and the start goes on, so READY here is not
                # yet the end of the start path.
                m = re.search(rf"^styx-engine: fault: failing call {n} \((.*)\)$", err, re.M)
                if m is not None and m.group(1) in FALLBACK_CALLS:
                    fell_back.append(m.group(1))
                    continue
                break
            err = p.stderr.read()
            m = re.search(rf"^styx-engine: fault: failing call {n} \((.*)\)$", err, re.M)
            self.assertIsNotNone(m, f"call {n} was not failed: {err}")
            self.assertIn(p.returncode, (1, 2), f"call {n} ({m.group(1)}): {err}")
            after = err[m.end():]
            self.assertRegex(after, STEP, f"call {n} ({m.group(1)}): no step named: {err}")
            failed.append(m.group(1))
            q = self.start()
            self.wait_ready(q)
            rc, _ = self.stop(q)
            self.assertEqual(rc, 0, f"normal start after failing call {n}")
        else:
            self.fail("the start path never reached READY")
        print(f"\n{len(failed)} startup calls failed in turn: {' '.join(sorted(set(failed)))}")
        print(f"{len(fell_back)} offload probes failed and fell back: {' '.join(fell_back)}")
        # Every kind of startup call the engine makes was among them.
        for call in ("pthread_sigmask", "sigaction", "pthread_setname_np", "mkdir", "flock",
                     "open", "fstat", "signalfd", "mmap", "open /dev/net/tun", "ioctl TUNSETIFF",
                     "ioctl SIOCSIFMTU", "socket", "bind", "setsockopt SO_REUSEPORT",
                     "setsockopt SO_ATTACH_REUSEPORT_CBPF", "eventfd", "epoll_create1",
                     "epoll_ctl ADD", "timerfd_create", "pthread_create", "sendto"):
            self.assertIn(call, failed)

    def test_memlock_limit_below_need_exits_1(self):
        # Feature 1 §4.3 under the M3 start path: secrets live only in
        # locked memory, with no fallback. Below its RLIMIT_MEMLOCK need
        # (372736 bytes at the default 64 peers) the engine exits 1 at
        # step 6 with a message naming locked memory and the limit to set.
        # Root with CAP_IPC_LOCK ignores the limit, so the child drops that
        # capability from its bounding set before exec: after exec, root's
        # capabilities are the bounding set.
        cap_ipc_lock, pr_capbset_drop = 14, 24
        limit = 64 * 1024

        def lower():
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(pr_capbset_drop, cap_ipc_lock, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "prctl(PR_CAPBSET_DROP)")
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (limit, limit))

        r = subprocess.run(self.cmd(), env=self.env(), capture_output=True, text=True,
                           timeout=10, preexec_fn=lower)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertRegex(r.stderr, r"(?m)^styx-engine: allocate: .*mlock.*RLIMIT_MEMLOCK is 65536 bytes")
        self.assertIn("raise RLIMIT_MEMLOCK to at least", r.stderr)
        # Crash-only: the next start, with the limit restored, succeeds.
        p = self.start()
        self.wait_ready(p)
        rc, _ = self.stop(p)
        self.assertEqual(rc, 0)

    def test_unreachable_notify_socket_exits_1(self):
        r = subprocess.run(self.cmd(),
                           env=self.env(NOTIFY_SOCKET=os.path.join(self.tmp.name, "nobody")),
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 1)
        self.assertIn("notify: sendto:", r.stderr)


if __name__ == "__main__":
    unittest.main()
