"""Tests for rekey_window.py, the rekey scenario's loss verdict (decision 0017).

Runs without root, in every preset (ctest NetnsTools.RekeyWindow).
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rekey_window.py")

RATE = 1000  # packets per second: sequence n is due at START + n / 1000
START = 100.0
SENT = 100_000  # a 100 s stream


class RekeyWindowTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def run_script(self, gaps, *, window=(150.0, 152.0), late_ms=0.0, max_seen=SENT,
                   events=()):
        path = os.path.join(self.dir.name, "gaps")
        with open(path, "w", encoding="ascii") as f:
            for first, length in gaps:
                f.write(f"{first} {length}\n")
        cmd = [sys.executable, "-B", SCRIPT, "--rate", str(RATE), "--late-ms", str(late_ms),
               "--window", str(window[0]), str(window[1])]
        for name, t in events:
            cmd += ["--event", name, str(t)]
        cmd += ["--dir", "B->A", str(START), str(SENT), str(max_seen), path]
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    # The window [150, 152] s is sequence numbers [50000, 52001).

    def test_no_loss_passes(self):
        r = self.run_script([])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_any_loss_in_window_fails_on_a_clean_background(self):
        r = self.run_script([(51000, 1)])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL", r.stdout)

    def test_loss_outside_window_only_passes(self):
        r = self.run_script([(10_000, 300), (80_000, 50)])
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_window_loss_within_bursty_background_passes(self):
        # The failing CI run's shape: background bursts up to 287, and a
        # 199-packet burst in the window.
        background = [(i * 3000, 200 + (i % 4) * 29) for i in range(1, 15)]
        r = self.run_script([*background, (51000, 199)])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ok", r.stdout)

    def test_window_loss_beyond_every_background_window_fails(self):
        background = [(i * 3000, 100) for i in range(1, 15)]
        r = self.run_script([*background, (50500, 150)])
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_tail_never_received_counts_as_loss(self):
        # The last 300 packets never arrived (max = SENT - 300): a burst at
        # the end, counted as loss, after the tunnel kept delivering.
        r = self.run_script([], max_seen=SENT - 300)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("background: lost 300 ", r.stdout)

    def test_tunnel_dead_after_the_rekey_fails(self):
        # Nothing after 51500 arrived: the background (the dead stream after
        # the rekey) is worse than the window, so only liveness catches it.
        r = self.run_script([], max_seen=51500)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("delivered nothing for a whole second", r.stdout)

    def test_a_dead_second_later_on_fails(self):
        # Exactly one second's worth of packets, at any alignment.
        self.assertEqual(self.run_script([(70_123, 1000)]).returncode, 1)
        self.assertEqual(self.run_script([(70_123, 999)]).returncode, 0)

    def test_stream_must_outlast_the_window(self):
        r = self.run_script([], window=(150.0, 199.5))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("stream ended", r.stdout)

    def test_pacing_lateness_widens_the_window_backwards(self):
        # Sequence 49700 is due at 149.7 s, before the window; with the
        # sender up to 500 ms late it may have been sent inside it.
        self.assertEqual(self.run_script([(49700, 5)]).returncode, 0)
        self.assertEqual(self.run_script([(49700, 5)], late_ms=500).returncode, 1)

    def test_no_background_is_strict(self):
        # A window covering all but the last two seconds of the stream.
        r = self.run_script([(51000, 1)], window=(90.0, 198.0))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no background", r.stdout)

    def test_events_are_reported_as_sequence_numbers(self):
        r = self.run_script([], events=[("rekey-wanted", 150.5), ("established", 151.25)])
        self.assertIn("event rekey-wanted t=150.500000 seq=50500", r.stdout)
        self.assertIn("event established t=151.250000 seq=51250", r.stdout)

    def test_gap_outside_the_stream_is_bad_input(self):
        r = self.run_script([(SENT - 1, 5)])
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
