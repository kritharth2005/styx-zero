"""Tests for the Python reference implementation (tools/refimpl/styxref.py).

Known-answer tests use published vectors. The rest check properties that the
feature 1 document states, so that the oracle is held to the document and not
only to itself. Run with: python3 -m unittest discover -s tools/refimpl
"""

import hashlib
import ipaddress
import json
import pathlib
import struct
import unittest

import styxref as R
import gen_vectors

REPO = pathlib.Path(__file__).resolve().parents[2]


def h(s: str) -> bytes:
    return bytes.fromhex("".join(s.split()))


class XChaChaDraftVectors(unittest.TestCase):
    """K2: draft-irtf-cfrg-xchacha-03."""

    def test_hchacha20_section_2_2_1(self):
        key = bytes(range(32))
        nonce = h("000000090000004a0000000031415927")
        self.assertEqual(
            R.hchacha20(key, nonce),
            h("82413b42 27b27bfe d30e4250 8a877d73 a0f9e4d5 8a74a853 c12ec413 26d3ecdc"),
        )

    def test_xaead_appendix_a_3_1(self):
        pt = h(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
            "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
            "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
            "637265656e20776f756c642062652069742e"
        )
        ad = h("50515253c0c1c2c3c4c5c6c7")
        key = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = h("404142434445464748494a4b4c4d4e4f5051525354555657")
        ct = h(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13b52e"
        )
        tag = h("c0875924c1c7987947deafd8780acf49")
        self.assertEqual(R.xaead_encrypt(key, nonce, pt, ad), ct + tag)
        self.assertEqual(R.xaead_decrypt(key, nonce, ct + tag, ad), pt)
        bad = bytearray(ct + tag)
        bad[-1] ^= 1
        with self.assertRaises(R.AuthError):
            R.xaead_decrypt(key, nonce, bytes(bad), ad)


class Primitives(unittest.TestCase):
    def test_aead_nonce_is_four_zero_bytes_then_le_counter(self):
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        key = bytes(range(32))
        counter = 0x0102030405060708
        expected = ChaCha20Poly1305(key).encrypt(
            b"\0\0\0\0" + struct.pack("<Q", counter), b"payload", b"ad"
        )
        self.assertEqual(R.aead_encrypt(key, counter, b"payload", b"ad"), expected)

    def test_hmac_is_rfc2104_over_blake2s_not_keyed_blake2s(self):
        key, msg = b"k" * 32, b"message"
        ipad = bytes(b ^ 0x36 for b in key.ljust(64, b"\0"))
        opad = bytes(b ^ 0x5C for b in key.ljust(64, b"\0"))
        inner = hashlib.blake2s(ipad + msg).digest()
        manual = hashlib.blake2s(opad + inner).digest()
        self.assertEqual(R.hmac(key, msg), manual)
        self.assertNotEqual(R.hmac(key, msg), hashlib.blake2s(msg, key=key).digest())

    def test_mac_is_keyed_blake2s_16(self):
        self.assertEqual(
            R.mac(b"k" * 32, b"x"), hashlib.blake2s(b"x", key=b"k" * 32, digest_size=16).digest()
        )

    def test_kdf_matches_section_2_1(self):
        key, inp = b"c" * 32, b"input"
        t0 = R.hmac(key, inp)
        t1 = R.hmac(t0, b"\x01")
        t2 = R.hmac(t0, t1 + b"\x02")
        t3 = R.hmac(t0, t2 + b"\x03")
        self.assertEqual(R.kdf(1, key, inp), (t1,))
        self.assertEqual(R.kdf(2, key, inp), (t1, t2))
        self.assertEqual(R.kdf(3, key, inp), (t1, t2, t3))

    def test_dh_rejects_all_zero_result(self):
        priv = bytes(range(32))
        for low_order in (bytes(32), b"\x01" + bytes(31)):
            with self.assertRaises(R.DHError):
                R.dh(priv, low_order)


class Timestamps(unittest.TestCase):
    def test_base_is_2_62_plus_10_and_nanoseconds_round_down_to_2_24(self):
        ts = R.tai64n(1_000_000_000, 123_456_789)
        self.assertEqual(len(ts), 12)
        secs, ns = struct.unpack(">QI", ts)
        self.assertEqual(secs, (1 << 62) + 10 + 1_000_000_000)
        self.assertEqual(ns, 117_440_512)  # 7 * 2^24
        self.assertEqual(ns % (1 << 24), 0)

    def test_styx_rule_is_strictly_increasing_when_clock_steps_back_an_hour(self):
        src = R.TimestampSource()
        a = src.next(1_000_000_000, 500_000_000)
        b = src.next(1_000_000_000 - 3600, 0)
        c = src.next(1_000_000_000 - 3600, 0)
        self.assertLess(a, b)
        self.assertLess(b, c)
        self.assertEqual(src.wall_clock_behind_count, 2)
        self.assertEqual(src.last_sent, c)

    def test_rounding_step_carries_into_the_next_second(self):
        src = R.TimestampSource()
        last_unit = 59 * (1 << 24)  # largest multiple of 2^24 below 10^9
        first = src.next(5, last_unit)
        second = src.next(5, last_unit)
        self.assertEqual(struct.unpack(">QI", first), ((1 << 62) + 10 + 5, last_unit))
        self.assertEqual(struct.unpack(">QI", second), ((1 << 62) + 10 + 6, 0))

    def test_wall_clock_ahead_is_used_as_is(self):
        src = R.TimestampSource()
        src.next(10, 0)
        later = src.next(20, 0)
        self.assertEqual(struct.unpack(">QI", later), ((1 << 62) + 10 + 20, 0))
        self.assertEqual(src.wall_clock_behind_count, 0)


def make_pair(psk=bytes(32)):
    ini = R.StaticIdentity(hashlib.blake2s(b"test initiator").digest())
    rsp = R.StaticIdentity(hashlib.blake2s(b"test responder").digest())
    return ini, rsp, psk


def run_handshake(psk=bytes(32), cookie=None):
    ini, rsp, psk = make_pair(psk)
    e_i = hashlib.blake2s(b"test e_i").digest()
    e_r = hashlib.blake2s(b"test e_r").digest()
    ts = R.tai64n(1_700_000_000, 0)
    msg1, ini_state = R.create_initiation(ini, rsp.public, psk, e_i, 0x11111111, ts, cookie=cookie)
    consumed = R.consume_initiation(rsp, msg1)
    msg2, rsp_keys = R.create_response(rsp, consumed, ini.public, psk, e_r, 0x22222222)
    ini_keys = R.consume_response(ini_state, msg2)
    return ini, rsp, msg1, msg2, consumed, ini_keys, rsp_keys


class Handshake(unittest.TestCase):
    def test_lengths_header_words_and_indices(self):
        _, _, msg1, msg2, _, _, _ = run_handshake()
        self.assertEqual(len(msg1), 148)
        self.assertEqual(len(msg2), 92)
        self.assertEqual(struct.unpack_from("<I", msg1, 0)[0], 1)
        self.assertEqual(struct.unpack_from("<I", msg2, 0)[0], 2)
        self.assertEqual(struct.unpack_from("<I", msg1, 4)[0], 0x11111111)
        self.assertEqual(struct.unpack_from("<II", msg2, 4), (0x22222222, 0x11111111))

    def test_both_sides_derive_mirrored_distinct_keys(self):
        for psk in (bytes(32), bytes(range(32))):
            _, _, _, _, _, ini_keys, rsp_keys = run_handshake(psk)
            self.assertEqual(ini_keys.send, rsp_keys.recv)
            self.assertEqual(ini_keys.recv, rsp_keys.send)
            self.assertNotEqual(ini_keys.send, ini_keys.recv)

    def test_psk_changes_the_keys(self):
        a = run_handshake(bytes(32))[5]
        b = run_handshake(bytes(range(32)))[5]
        self.assertNotEqual(a.send, b.send)

    def test_mismatched_psk_fails_at_the_initiator(self):
        ini, rsp, _ = make_pair()
        e_i, e_r = hashlib.blake2s(b"a").digest(), hashlib.blake2s(b"b").digest()
        ts = R.tai64n(1_700_000_000, 0)
        msg1, st = R.create_initiation(ini, rsp.public, bytes(32), e_i, 1, ts)
        consumed = R.consume_initiation(rsp, msg1)
        msg2, _ = R.create_response(rsp, consumed, ini.public, b"\x01" * 32, e_r, 2)
        with self.assertRaises(R.AuthError):
            R.consume_response(st, msg2)

    def test_responder_learns_initiator_static_and_timestamp(self):
        ini, _, _, _, consumed, _, _ = run_handshake()
        self.assertEqual(consumed.initiator_static, ini.public)
        self.assertEqual(consumed.timestamp, R.tai64n(1_700_000_000, 0))

    def test_mac1_covers_the_stated_ranges(self):
        ini, rsp, msg1, msg2, _, _, _ = run_handshake()
        self.assertEqual(
            msg1[116:132], R.mac(R.hash(b"mac1----" + rsp.public), msg1[:116])
        )
        self.assertEqual(msg2[60:76], R.mac(R.hash(b"mac1----" + ini.public), msg2[:60]))
        self.assertEqual(msg1[132:148], bytes(16))
        self.assertEqual(msg2[76:92], bytes(16))

    def test_tampered_mac1_or_ciphertext_is_rejected(self):
        _, rsp, msg1, _, _, _, _ = run_handshake()
        for pos in (5, 50, 100, 120):
            bad = bytearray(msg1)
            bad[pos] ^= 1
            with self.assertRaises(R.AuthError):
                R.consume_initiation(rsp, bytes(bad))

    def test_wrong_length_is_rejected(self):
        _, rsp, msg1, _, _, _, _ = run_handshake()
        with self.assertRaises(R.FormatError):
            R.consume_initiation(rsp, msg1 + b"\0")

    def test_mac2_uses_the_cookie(self):
        cookie = bytes(range(16))
        _, _, msg1, _, _, _, _ = run_handshake(cookie=cookie)
        self.assertEqual(msg1[132:148], R.mac(cookie, msg1[:132]))


class Cookies(unittest.TestCase):
    def test_cookie_binds_ip_and_port(self):
        secret = bytes(range(32))
        ip = ipaddress.ip_address("192.0.2.1")
        a = R.make_cookie(secret, ip, 51820)
        self.assertEqual(a, R.mac(secret, ip.packed + struct.pack(">H", 51820)))
        self.assertNotEqual(a, R.make_cookie(secret, ip, 51821))
        self.assertNotEqual(a, R.make_cookie(secret, ipaddress.ip_address("192.0.2.2"), 51820))

    def test_cookie_reply_round_trip(self):
        _, rsp, msg1, _, _, _, _ = run_handshake()
        cookie = bytes(range(16))
        nonce = bytes(range(24))
        reply = R.create_cookie_reply(rsp.public, msg1, cookie, nonce)
        self.assertEqual(len(reply), 64)
        self.assertEqual(struct.unpack_from("<II", reply, 0), (3, 0x11111111))
        self.assertEqual(R.consume_cookie_reply(rsp.public, msg1[116:132], reply), cookie)
        with self.assertRaises(R.AuthError):
            R.consume_cookie_reply(rsp.public, bytes(16), reply)


def ipv4_packet(total_len: int) -> bytes:
    payload = bytes((i * 7) & 0xFF for i in range(total_len - 28))  # 20 IPv4 + 8 UDP
    return R.ipv4_udp_packet("10.0.0.1", "10.0.0.2", payload)


class DataPackets(unittest.TestCase):
    MTU = 1420

    def test_padding_is_min_of_align16_and_mtu(self):
        self.assertEqual(R.padded_length(0, self.MTU), 0)
        self.assertEqual(R.padded_length(1, self.MTU), 16)
        self.assertEqual(R.padded_length(16, self.MTU), 16)
        self.assertEqual(R.padded_length(1409, self.MTU), 1420)
        self.assertEqual(R.padded_length(1420, self.MTU), 1420)

    def test_every_inner_length_from_0_to_mtu_round_trips(self):
        """§10.2 padding test, decision 0005."""
        key = bytes(range(32))
        for n in [0] + list(range(28, self.MTU + 1)):
            inner = b"" if n == 0 else ipv4_packet(n)
            msg = R.encrypt_data(key, 7, n, inner, self.MTU)
            self.assertGreaterEqual(len(msg), 32)
            self.assertTrue(R.data_length_valid(len(msg)))
            idx, counter, plain = R.decrypt_data(key, msg)
            self.assertEqual((idx, counter), (7, n))
            self.assertEqual(R.strip_padding(plain), inner)

    def test_full_mtu_packet_is_not_a_multiple_of_16(self):
        msg = R.encrypt_data(bytes(32), 1, 0, ipv4_packet(self.MTU), self.MTU)
        self.assertEqual(len(msg), 16 + 1420 + 16)
        self.assertNotEqual((len(msg) - 16) % 16, 0)

    def test_keepalive_is_32_bytes(self):
        msg = R.encrypt_data(bytes(32), 1, 0, b"", self.MTU)
        self.assertEqual(len(msg), 32)
        self.assertFalse(R.data_length_valid(31))

    def test_inconsistent_ip_length_is_dropped(self):
        pkt = bytearray(ipv4_packet(100))
        struct.pack_into(">H", pkt, 2, 200)
        with self.assertRaises(R.FormatError):
            R.strip_padding(bytes(pkt))

    def test_ipv6_length_recovered(self):
        pkt = R.ipv6_udp_packet("fd00::1", "fd00::2", b"x" * 37)
        msg = R.encrypt_data(bytes(32), 1, 0, pkt, self.MTU)
        self.assertEqual(R.strip_padding(R.decrypt_data(bytes(32), msg)[2]), pkt)


class GoldenVectorsAreUpToDate(unittest.TestCase):
    def test_checked_in_vectors_match_the_generator(self):
        for name, content in gen_vectors.render_all().items():
            path = REPO / "tests" / "vectors" / name
            self.assertTrue(path.exists(), f"{path} missing; run tools/refimpl/gen_vectors.py")
            data = content if isinstance(content, bytes) else content.encode("utf-8")
            self.assertEqual(path.read_bytes(), data, f"{name} is stale")
            if name.endswith(".json"):
                json.loads(content)


if __name__ == "__main__":
    unittest.main()
