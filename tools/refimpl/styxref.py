"""Styx protocol v1 reference implementation (feature 1), for golden vectors.

Written from docs/features/01-wire-protocol-and-sessions.md alone, as an
independent oracle for the C++ library: it shares no code with it. Section
numbers below refer to that document; decisions to docs/decisions/.

Primitives come from the `cryptography` package (X25519, ChaCha20-Poly1305)
and `hashlib` (BLAKE2s). HChaCha20 (K2, decision 0008) is written here, since
neither provides it.

This is test tooling. It is not constant-time and does not zeroize secrets.
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# §2.2
CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"
LABEL_COOKIE = b"cookie--"

# §1
MSG_INITIATION, MSG_RESPONSE, MSG_COOKIE_REPLY, MSG_DATA = 1, 2, 3, 4
INITIATION_LEN, RESPONSE_LEN, COOKIE_REPLY_LEN = 148, 92, 64
DATA_MIN_LEN = 32  # decision 0005: the only length rule for type 4

# §2.3, decision 0006
TAI64N_BASE = (1 << 62) + 10
TIMESTAMP_STEP_NS = 1 << 24
NS_PER_S = 1_000_000_000


class AuthError(Exception):
    """A MAC, AEAD tag or identity check failed."""


class DHError(AuthError):
    """X25519 produced 32 zero bytes (§2.1)."""


class FormatError(Exception):
    """Wrong length, header word or inner packet length."""


# ---------------------------------------------------------------- §2.1 primitives


def hash(data: bytes) -> bytes:  # noqa: A001 (the document's name)
    return hashlib.blake2s(data).digest()


def mac(key: bytes, data: bytes) -> bytes:
    """Keyed BLAKE2s, 16-byte output."""
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


def hmac(key: bytes, data: bytes) -> bytes:
    """HMAC (RFC 2104) over BLAKE2s (64-byte block), 32-byte output."""
    block = 64
    if len(key) > block:
        key = hash(key)
    key = key.ljust(block, b"\0")
    inner = hash(bytes(b ^ 0x36 for b in key) + data)
    return hash(bytes(b ^ 0x5C for b in key) + inner)


def kdf(n: int, key: bytes, data: bytes) -> tuple[bytes, ...]:
    t0 = hmac(key, data)
    out = [hmac(t0, b"\x01")]
    for i in range(2, n + 1):
        out.append(hmac(t0, out[-1] + bytes([i])))
    return tuple(out)


def _nonce12(counter: int) -> bytes:
    return b"\0\0\0\0" + struct.pack("<Q", counter)


def aead_encrypt(key: bytes, counter: int, plaintext: bytes, ad: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(_nonce12(counter), plaintext, ad)


def aead_decrypt(key: bytes, counter: int, ciphertext: bytes, ad: bytes) -> bytes:
    try:
        return ChaCha20Poly1305(key).decrypt(_nonce12(counter), ciphertext, ad)
    except InvalidTag as e:
        raise AuthError("aead") from e


def public_key(private: bytes) -> bytes:
    return (
        X25519PrivateKey.from_private_bytes(private)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def dh(private: bytes, public: bytes) -> bytes:
    try:
        out = X25519PrivateKey.from_private_bytes(private).exchange(
            X25519PublicKey.from_public_bytes(public)
        )
    except ValueError as e:  # the library refuses an all-zero shared secret
        raise DHError("all-zero X25519 result") from e
    if out == bytes(32):
        raise DHError("all-zero X25519 result")
    return out


# ---------------------------------------------------------------- K2: XChaCha20-Poly1305

_SIGMA = struct.unpack("<4I", b"expand 32-byte k")


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """draft-irtf-cfrg-xchacha-03 §2.2: ChaCha20 state with the 128-bit nonce in
    place of counter and nonce, 20 rounds, no final addition; returns words
    0..3 and 12..15, little-endian."""
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("hchacha20 takes a 32-byte key and a 16-byte nonce")
    s = list(_SIGMA) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter_round(s, 0, 4, 8, 12)
        _quarter_round(s, 1, 5, 9, 13)
        _quarter_round(s, 2, 6, 10, 14)
        _quarter_round(s, 3, 7, 11, 15)
        _quarter_round(s, 0, 5, 10, 15)
        _quarter_round(s, 1, 6, 11, 12)
        _quarter_round(s, 2, 7, 8, 13)
        _quarter_round(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def _xaead_parts(key: bytes, nonce24: bytes) -> tuple[ChaCha20Poly1305, bytes]:
    if len(nonce24) != 24:
        raise ValueError("xaead takes a 24-byte nonce")
    return ChaCha20Poly1305(hchacha20(key, nonce24[:16])), b"\0\0\0\0" + nonce24[16:]


def xaead_encrypt(key: bytes, nonce24: bytes, plaintext: bytes, ad: bytes) -> bytes:
    aead, nonce = _xaead_parts(key, nonce24)
    return aead.encrypt(nonce, plaintext, ad)


def xaead_decrypt(key: bytes, nonce24: bytes, ciphertext: bytes, ad: bytes) -> bytes:
    aead, nonce = _xaead_parts(key, nonce24)
    try:
        return aead.decrypt(nonce, ciphertext, ad)
    except InvalidTag as e:
        raise AuthError("xaead") from e


# ---------------------------------------------------------------- §2.3 timestamps


def _round_ns(ns: int) -> int:
    return ns - ns % TIMESTAMP_STEP_NS


def tai64n(unix_seconds: int, nanoseconds: int) -> bytes:
    return struct.pack(">QI", TAI64N_BASE + unix_seconds, _round_ns(nanoseconds))


class TimestampSource:
    """The Styx rule: strictly increasing timestamps per peer, even when the
    wall clock steps backwards."""

    def __init__(self) -> None:
        self._last: tuple[int, int] | None = None  # (unix seconds, rounded ns)
        self.wall_clock_behind_count = 0

    @property
    def last_sent(self) -> bytes | None:
        return None if self._last is None else tai64n(*self._last)

    def next(self, unix_seconds: int, nanoseconds: int) -> bytes:
        wall = (unix_seconds, _round_ns(nanoseconds))
        if self._last is None or wall > self._last:
            chosen = wall
        else:
            if wall < self._last:
                self.wall_clock_behind_count += 1
            sec, ns = self._last
            ns += TIMESTAMP_STEP_NS
            if ns >= NS_PER_S:
                sec, ns = sec + 1, 0
            chosen = (sec, ns)
        self._last = chosen
        return tai64n(*chosen)


# ---------------------------------------------------------------- §2.2 handshake


@dataclass(frozen=True)
class StaticIdentity:
    private: bytes

    @property
    def public(self) -> bytes:
        return public_key(self.private)


def mac1_key(public: bytes) -> bytes:
    return hash(LABEL_MAC1 + public)


def cookie_key(public: bytes) -> bytes:
    return hash(LABEL_COOKIE + public)


def _macs(body: bytes, receiver_public: bytes, cookie: bytes | None) -> bytes:
    m1 = mac(mac1_key(receiver_public), body)
    m2 = bytes(16) if cookie is None else mac(cookie, body + m1)
    return body + m1 + m2


def _check_mac1(msg: bytes, mac1_offset: int, own_public: bytes) -> None:
    if mac(mac1_key(own_public), msg[:mac1_offset]) != msg[mac1_offset : mac1_offset + 16]:
        raise AuthError("mac1")


def _check_header(msg: bytes, msg_type: int, length: int) -> None:
    if len(msg) != length:
        raise FormatError("length")
    if struct.unpack_from("<I", msg, 0)[0] != msg_type:
        raise FormatError("header word")


@dataclass
class InitiatorState:
    """Initiator after sending message 1 (§2.2)."""

    static: StaticIdentity
    responder_public: bytes
    psk: bytes
    ephemeral_private: bytes
    sender_index: int
    chaining_key: bytes
    hash: bytes


@dataclass
class ConsumedInitiation:
    """Responder after consuming message 1 (§2.2, §3 steps 1-2, 5, 7)."""

    sender_index: int
    initiator_ephemeral: bytes
    initiator_static: bytes
    timestamp: bytes
    chaining_key: bytes
    hash: bytes


@dataclass
class Session:
    """Transport keys after message 2, plus the final C and H for vectors."""

    send: bytes
    recv: bytes
    chaining_key: bytes
    hash: bytes


def _initial_state(responder_public: bytes) -> tuple[bytes, bytes]:
    c = hash(CONSTRUCTION)
    h = hash(c + IDENTIFIER)
    h = hash(h + responder_public)
    return c, h


def create_initiation(
    static: StaticIdentity,
    responder_public: bytes,
    psk: bytes,
    ephemeral_private: bytes,
    sender_index: int,
    timestamp: bytes,
    cookie: bytes | None = None,
) -> tuple[bytes, InitiatorState]:
    c, h = _initial_state(responder_public)
    e_pub = public_key(ephemeral_private)
    (c,) = kdf(1, c, e_pub)
    h = hash(h + e_pub)
    c, k = kdf(2, c, dh(ephemeral_private, responder_public))
    enc_static = aead_encrypt(k, 0, static.public, h)
    h = hash(h + enc_static)
    c, k = kdf(2, c, dh(static.private, responder_public))
    enc_ts = aead_encrypt(k, 0, timestamp, h)
    h = hash(h + enc_ts)
    body = struct.pack("<II", MSG_INITIATION, sender_index) + e_pub + enc_static + enc_ts
    msg = _macs(body, responder_public, cookie)
    return msg, InitiatorState(static, responder_public, psk, ephemeral_private, sender_index, c, h)


def consume_initiation(responder: StaticIdentity, msg: bytes) -> ConsumedInitiation:
    _check_header(msg, MSG_INITIATION, INITIATION_LEN)
    _check_mac1(msg, 116, responder.public)
    (sender_index,) = struct.unpack_from("<I", msg, 4)
    e_pub, enc_static, enc_ts = msg[8:40], msg[40:88], msg[88:116]
    c, h = _initial_state(responder.public)
    (c,) = kdf(1, c, e_pub)
    h = hash(h + e_pub)
    c, k = kdf(2, c, dh(responder.private, e_pub))
    s_pub = aead_decrypt(k, 0, enc_static, h)
    h = hash(h + enc_static)
    c, k = kdf(2, c, dh(responder.private, s_pub))
    ts = aead_decrypt(k, 0, enc_ts, h)
    h = hash(h + enc_ts)
    return ConsumedInitiation(sender_index, e_pub, s_pub, ts, c, h)


def _response_keys(c: bytes, h: bytes, psk: bytes, e_r_pub: bytes, dh1: bytes, dh2: bytes):
    (c,) = kdf(1, c, e_r_pub)
    h = hash(h + e_r_pub)
    (c,) = kdf(1, c, dh1)
    (c,) = kdf(1, c, dh2)
    c, tau, k = kdf(3, c, psk)
    h = hash(h + tau)
    return c, h, k


def create_response(
    responder: StaticIdentity,
    consumed: ConsumedInitiation,
    peer_public: bytes,
    psk: bytes,
    ephemeral_private: bytes,
    sender_index: int,
    cookie: bytes | None = None,
) -> tuple[bytes, Session]:
    """`peer_public` is the configured peer the caller looked up (§3 step 6)."""
    if consumed.initiator_static != peer_public:
        raise AuthError("static key is not the configured peer")
    e_pub = public_key(ephemeral_private)
    c, h, k = _response_keys(
        consumed.chaining_key,
        consumed.hash,
        psk,
        e_pub,
        dh(ephemeral_private, consumed.initiator_ephemeral),
        dh(ephemeral_private, peer_public),
    )
    enc_nothing = aead_encrypt(k, 0, b"", h)
    h = hash(h + enc_nothing)
    body = struct.pack("<III", MSG_RESPONSE, sender_index, consumed.sender_index) + e_pub + enc_nothing
    msg = _macs(body, peer_public, cookie)
    t1, t2 = kdf(2, c, b"")
    return msg, Session(send=t2, recv=t1, chaining_key=c, hash=h)


def consume_response(state: InitiatorState, msg: bytes) -> Session:
    _check_header(msg, MSG_RESPONSE, RESPONSE_LEN)
    _check_mac1(msg, 60, state.static.public)
    _, receiver_index = struct.unpack_from("<II", msg, 4)
    if receiver_index != state.sender_index:
        raise AuthError("receiver_index does not match a pending handshake")
    e_pub, enc_nothing = msg[12:44], msg[44:60]
    c, h, k = _response_keys(
        state.chaining_key,
        state.hash,
        state.psk,
        e_pub,
        dh(state.ephemeral_private, e_pub),
        dh(state.static.private, e_pub),
    )
    aead_decrypt(k, 0, enc_nothing, h)
    h = hash(h + enc_nothing)
    t1, t2 = kdf(2, c, b"")
    return Session(send=t1, recv=t2, chaining_key=c, hash=h)


# ---------------------------------------------------------------- §2.4, §1.4 cookies


def make_cookie(secret: bytes, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> bytes:
    return mac(secret, ip.packed + struct.pack(">H", port))


def _answered_mac1(answered: bytes) -> bytes:
    if len(answered) == INITIATION_LEN:
        return answered[116:132]
    if len(answered) == RESPONSE_LEN:
        return answered[60:76]
    raise FormatError("only handshake messages are answered with a cookie")


def create_cookie_reply(sender_public: bytes, answered: bytes, cookie: bytes, nonce24: bytes) -> bytes:
    """`sender_public` is the static key of the side sending the reply."""
    (receiver_index,) = struct.unpack_from("<I", answered, 4)
    enc = xaead_encrypt(cookie_key(sender_public), nonce24, cookie, _answered_mac1(answered))
    return struct.pack("<II", MSG_COOKIE_REPLY, receiver_index) + nonce24 + enc


def consume_cookie_reply(sender_public: bytes, answered_mac1: bytes, reply: bytes) -> bytes:
    _check_header(reply, MSG_COOKIE_REPLY, COOKIE_REPLY_LEN)
    return xaead_decrypt(cookie_key(sender_public), reply[8:32], reply[32:64], answered_mac1)


# ---------------------------------------------------------------- §1.5, §5, §6 data


def padded_length(n: int, mtu: int) -> int:
    """Decision 0005: min(ALIGN(n, 16), MTU), never shorter than the packet."""
    return max(n, min((n + 15) & ~15, mtu))


def data_length_valid(length: int) -> bool:
    return length >= DATA_MIN_LEN


def encrypt_data(key: bytes, receiver_index: int, counter: int, inner: bytes, mtu: int) -> bytes:
    plaintext = inner + bytes(padded_length(len(inner), mtu) - len(inner))
    header = struct.pack("<IIQ", MSG_DATA, receiver_index, counter)
    return header + aead_encrypt(key, counter, plaintext, b"")


def decrypt_data(key: bytes, msg: bytes) -> tuple[int, int, bytes]:
    if not data_length_valid(len(msg)) or struct.unpack_from("<I", msg, 0)[0] != MSG_DATA:
        raise FormatError("data packet")
    _, receiver_index, counter = struct.unpack_from("<IIQ", msg, 0)
    return receiver_index, counter, aead_decrypt(key, counter, msg[16:], b"")


def strip_padding(plaintext: bytes) -> bytes:
    """Recover the inner packet from its IP header (§1.5). Empty is a keepalive."""
    if not plaintext:
        return b""
    version = plaintext[0] >> 4
    if version == 4 and len(plaintext) >= 20:
        (length,) = struct.unpack_from(">H", plaintext, 2)
        header = 20
    elif version == 6 and len(plaintext) >= 40:
        length = 40 + struct.unpack_from(">H", plaintext, 4)[0]
        header = 40
    else:
        raise FormatError("not an IP packet")
    if length < header or length > len(plaintext):
        raise FormatError("IP length inconsistent with the decrypted length")
    return plaintext[:length]


# ---------------------------------------------------------------- inner test packets


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


UDP_SRC_PORT, UDP_DST_PORT = 40000, 9


def ipv4_udp_packet(src: str, dst: str, payload: bytes) -> bytes:
    total = 20 + 8 + len(payload)
    s, d = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 17, 0, s, d)
    hdr = hdr[:10] + struct.pack(">H", _checksum(hdr)) + hdr[12:]
    udp = struct.pack(">HHHH", UDP_SRC_PORT, UDP_DST_PORT, 8 + len(payload), 0)
    return hdr + udp + payload


def ipv6_udp_packet(src: str, dst: str, payload: bytes) -> bytes:
    s, d = ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed
    udp_len = 8 + len(payload)
    hdr = struct.pack(">IHBB16s16s", 6 << 28, udp_len, 17, 64, s, d)
    pseudo = s + d + struct.pack(">I3xB", udp_len, 17)
    udp = struct.pack(">HHHH", UDP_SRC_PORT, UDP_DST_PORT, udp_len, 0) + payload
    csum = _checksum(pseudo + udp) or 0xFFFF
    return hdr + udp[:6] + struct.pack(">H", csum) + udp[8:]
