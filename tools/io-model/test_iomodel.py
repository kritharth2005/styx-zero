"""Tests of the Feature 4 reference model, and that tests/vectors/io/ is
what gen_io_vectors.py produces. Run: python3 -m unittest discover -s tools/io-model"""

from __future__ import annotations

import json
import unittest

import gen_io_vectors as G
import iomodel as M


def verifies(p: bytes) -> bool:
    """Receiver's check: the transport sum including the field folds to 0xffff."""
    h = M.parse_inner(p)
    return M.fold(M.ones_sum(p[h.ihl:h.total], M.pseudo_sum(p, h.v6, h.l4, h.total - h.ihl))) == 0xFFFF


class Checksum(unittest.TestCase):
    def test_rfc1071_example(self):
        # RFC 1071 §3: these bytes sum to 0xddf2.
        self.assertEqual(M.fold(M.ones_sum(bytes.fromhex("0001f203f4f5f6f7"))), 0xDDF2)
        self.assertEqual(M.checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)

    def test_odd_length_pads_with_zero(self):
        self.assertEqual(M.ones_sum(b"\x12"), 0x1200)


class Segmenter(unittest.TestCase):
    def test_every_segment_verifies_and_headers_follow_3_2(self):
        for case in G.segment_cases():
            for s in case["segments"]:
                p = bytes.fromhex(s["inner"])
                h = M.parse_inner(p)
                self.assertEqual(h.total, len(p), case["name"])
                if not h.v6:
                    self.assertEqual(M.checksum(p[:h.ihl]), 0, case["name"])
                if h.l4 and not case["name"].startswith(("none_plain", "err_")):
                    self.assertTrue(verifies(p), case["name"])

    def test_tcp_flags_and_ids(self):
        case = next(c for c in G.segment_cases() if c["name"] == "tcp4_four_segments_fin_psh_cwr")
        segs = [bytes.fromhex(s["inner"]) for s in case["segments"]]
        self.assertEqual([s[33] for s in segs], [M.ACK | M.CWR, M.ACK, M.ACK, M.ACK | M.PSH | M.FIN])
        self.assertEqual([int.from_bytes(s[4:6], "big") for s in segs], [0x1234 + i for i in range(4)])

    def test_wraps(self):
        case = next(c for c in G.segment_cases() if c["name"] == "tcp4_id_and_seq_wrap")
        segs = [bytes.fromhex(s["inner"]) for s in case["segments"]]
        self.assertEqual([int.from_bytes(s[4:6], "big") for s in segs], [0xFFFF, 0, 1])
        self.assertEqual([int.from_bytes(s[24:28], "big") for s in segs], [0xFFFFFC00, 0xFFFFFFE8, 0x3D0])


class RoundTrip(unittest.TestCase):
    """§11: segmenting a super-packet and coalescing its segments gives the
    super-packet back, byte for byte, with the same vnet header."""

    def check(self, vh: bytes, p: bytes, udp: bool = False):
        segs = M.segment(vh, p)
        self.assertIsInstance(segs, list)
        writes = M.coalesce(segs, M.Config(udp=udp))
        self.assertEqual(writes, [(vh, p)])

    def test_tcp4(self):
        self.check(*G.gso(G.ipv4(G.tcp(G.payload(9000), 77, M.ACK | M.PSH), M.TCP), M.GSO_TCPV4, 1380))

    def test_tcp6_options(self):
        self.check(*G.gso(G.ipv6(G.tcp(G.payload(5000, 1), 5, M.ACK, options=G.TS_OPT), M.TCP),
                          M.GSO_TCPV6, 1348))

    def test_udp4_and_udp6(self):
        self.check(*G.gso(G.ipv4(G.udp(G.payload(3000, 2)), M.UDP), M.GSO_UDP_L4, 1400), udp=True)
        self.check(*G.gso(G.ipv6(G.udp(G.payload(2500, 3)), M.UDP), M.GSO_UDP_L4, 1232), udp=True)


class Coalescer(unittest.TestCase):
    def test_merged_writes_finish_to_valid_packets(self):
        # Finishing a merged write's partial checksum and splitting it again
        # gives packets that verify.
        for case in G.coalesce_cases():
            for w in case["writes"]:
                vh = bytes.fromhex(w["vnet"])
                if vh[1] == M.GSO_NONE:
                    continue
                for s in M.segment(vh, bytes.fromhex(w["packet"])):
                    self.assertTrue(verifies(s), case["name"])


class Vectors(unittest.TestCase):
    def test_checked_in_vectors_are_fresh(self):
        for rel, content in G.render_all().items():
            self.assertEqual(G.read(G.OUT / rel, content), content,
                             f"tests/vectors/io/{rel} is stale")

    def test_json_parses(self):
        for name in ("segment", "coalesce"):
            with open(G.OUT / f"{name}.json") as f:
                self.assertTrue(json.load(f)["cases"])


if __name__ == "__main__":
    unittest.main()
