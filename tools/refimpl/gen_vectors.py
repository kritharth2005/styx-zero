#!/usr/bin/env python3
"""Generate the feature 1 golden vectors into tests/vectors/ (M1).

Every input is fixed (keys, ephemerals, PSKs, indices, clock, cookie secret,
nonces), so the output is deterministic. A vector is never edited by hand: if
one is wrong, fix this generator or styxref.py and explain why in the commit.

Each <name>.json is also rendered as tests/vectors/generated/<name>.hpp: the same
values as constexpr constants in namespace styx::vectors::<name>: nested
keys joined with "__", and lists of objects as constexpr arrays of structs,
so C++ tests need no JSON parser. Both forms are checked for staleness.

Usage: tools/refimpl/gen_vectors.py          write tests/vectors/*.json, generated/*.hpp
       tools/refimpl/gen_vectors.py --check  exit 1 if any file is stale
"""

from __future__ import annotations

import hashlib
import hmac as std_hmac
import ipaddress
import json
import pathlib
import re
import sys

import styxref as R

REPO = pathlib.Path(__file__).resolve().parents[2]
OUT = REPO / "tests" / "vectors"
MTU = 1420


def seed(label: str) -> bytes:
    """Fixed 32-byte secrets, derived from a label so they are reproducible
    and visibly not real keys. Used as raw X25519 private keys (both this
    implementation and HACL* clamp them)."""
    return R.hash(b"styx feature 1 test vector: " + label.encode())


def hx(b: bytes) -> str:
    return b.hex()


INI = R.StaticIdentity(seed("initiator static"))
RSP = R.StaticIdentity(seed("responder static"))
WALL = (1_767_225_600, 123_456_789)  # 2026-01-01T00:00:00.123456789Z
INI_INDEX, RSP_INDEX = 0x1A2B3C4D, 0x5E6F7081


def identities() -> dict:
    return {
        "initiator_static_private": hx(INI.private),
        "initiator_static_public": hx(INI.public),
        "responder_static_private": hx(RSP.private),
        "responder_static_public": hx(RSP.public),
    }


def initiation_record(msg: bytes, st: R.InitiatorState, ts: bytes, e_priv: bytes) -> dict:
    return {
        "initiator_ephemeral_private": hx(e_priv),
        "initiator_ephemeral_public": hx(R.public_key(e_priv)),
        "sender_index": st.sender_index,
        "timestamp_tai64n": hx(ts),
        "mac1_key": hx(R.mac1_key(RSP.public)),
        "chaining_key_after": hx(st.chaining_key),
        "hash_after": hx(st.hash),
        "mac1": hx(msg[116:132]),
        "mac2": hx(msg[132:148]),
        "message": hx(msg),
    }


def response_record(msg: bytes, sess: R.Session, e_priv: bytes) -> dict:
    return {
        "responder_ephemeral_private": hx(e_priv),
        "responder_ephemeral_public": hx(R.public_key(e_priv)),
        "sender_index": RSP_INDEX,
        "receiver_index": INI_INDEX,
        "mac1_key": hx(R.mac1_key(INI.public)),
        "chaining_key_after": hx(sess.chaining_key),
        "hash_after": hx(sess.hash),
        "mac1": hx(msg[60:76]),
        "mac2": hx(msg[76:92]),
        "message": hx(msg),
    }


def handshake(psk: bytes, ephemeral_tag: str, cookie: bytes | None = None, ts: bytes | None = None):
    e_i, e_r = seed(f"initiator ephemeral {ephemeral_tag}"), seed(f"responder ephemeral {ephemeral_tag}")
    ts = ts or R.tai64n(*WALL)
    msg1, st = R.create_initiation(INI, RSP.public, psk, e_i, INI_INDEX, ts, cookie=cookie)
    consumed = R.consume_initiation(RSP, msg1)
    assert consumed.timestamp == ts and consumed.initiator_static == INI.public
    msg2, rsp_sess = R.create_response(RSP, consumed, INI.public, psk, e_r, RSP_INDEX)
    ini_sess = R.consume_response(st, msg2)
    assert (ini_sess.send, ini_sess.recv) == (rsp_sess.recv, rsp_sess.send)
    assert ini_sess.chaining_key == rsp_sess.chaining_key and ini_sess.hash == rsp_sess.hash
    return msg1, st, ts, e_i, msg2, rsp_sess, e_r, ini_sess


def data_packets(ini_sess: R.Session, rsp_sess: R.Session) -> list[dict]:
    """The first three data packets each way (§9 M1): keepalives, padded
    packets, and full-MTU packets whose ciphertext is not a multiple of 16
    (decision 0005)."""
    v4 = lambda n: R.ipv4_udp_packet("10.0.0.1", "10.0.0.2", bytes((i * 7) & 0xFF for i in range(n)))
    v6 = lambda n: R.ipv6_udp_packet("fd00::2", "fd00::1", bytes((i * 11) & 0xFF for i in range(n)))
    plan = [
        ("initiator_to_responder", ini_sess.send, RSP_INDEX, 0, b"", "keepalive (confirms the keypair)"),
        ("initiator_to_responder", ini_sess.send, RSP_INDEX, 1, v4(33), "IPv4, 61 bytes, padded to 64"),
        ("initiator_to_responder", ini_sess.send, RSP_INDEX, 2, v4(MTU - 28), "IPv4, full MTU 1420, no padding"),
        ("responder_to_initiator", rsp_sess.send, INI_INDEX, 0, v6(29), "IPv6, 77 bytes, padded to 80"),
        ("responder_to_initiator", rsp_sess.send, INI_INDEX, 1, b"", "keepalive"),
        ("responder_to_initiator", rsp_sess.send, INI_INDEX, 2, v6(MTU - 48), "IPv6, full MTU 1420, no padding"),
    ]
    out = []
    for direction, key, receiver_index, counter, inner, note in plan:
        msg = R.encrypt_data(key, receiver_index, counter, inner, MTU)
        recv_key = rsp_sess.recv if direction == "initiator_to_responder" else ini_sess.recv
        idx, ctr, plain = R.decrypt_data(recv_key, msg)
        assert (idx, ctr) == (receiver_index, counter) and R.strip_padding(plain) == inner
        out.append({
            "direction": direction,
            "note": note,
            "receiver_index": receiver_index,
            "counter": counter,
            "inner_packet": hx(inner),
            "padded_plaintext_length": len(plain),
            "message": hx(msg),
        })
    return out


def transport(sess_i: R.Session) -> dict:
    return {"T1_initiator_send": hx(sess_i.send), "T2_initiator_receive": hx(sess_i.recv)}


def common_header(description: str) -> dict:
    return {
        "description": description,
        "generator": "tools/refimpl/gen_vectors.py (from docs/features/01-wire-protocol-and-sessions.md only)",
        "notes": [
            "Byte strings are lowercase hex. Integers are decimal.",
            "Private keys are raw 32-byte X25519 scalars before clamping.",
            "TAI64N uses base 2^62 + 10 and 2^24 ns rounding (decision 0006).",
            "Data packets: any length >= 32, padding min(ALIGN(len,16), MTU) (decision 0005).",
        ],
        "construction": R.CONSTRUCTION.decode(),
        "identifier": R.IDENTIFIER.decode(),
        "wall_clock": {"unix_seconds": WALL[0], "nanoseconds": WALL[1]},
        "mtu": MTU,
    }


def psk_case(psk: bytes, name: str) -> dict:
    msg1, st, ts, e_i, msg2, rsp_sess, e_r, ini_sess = handshake(psk, name)
    doc = common_header(f"Handshake without cookies, PSK {name}, then three data packets each way.")
    doc.update({
        "identities": identities(),
        "psk": hx(psk),
        "initiation": initiation_record(msg1, st, ts, e_i),
        "response": response_record(msg2, rsp_sess, e_r),
        "transport_keys": transport(ini_sess),
        "data": data_packets(ini_sess, rsp_sess),
    })
    return doc


def cookie_case() -> dict:
    psk = bytes(32)
    timestamps = R.TimestampSource()
    ts1 = timestamps.next(*WALL)
    msg1, st1, _, e_i1, *_ = handshake(psk, "cookie first", ts=ts1)

    secret = seed("responder cookie secret")
    src_ip, src_port = ipaddress.ip_address("192.0.2.1"), 51820
    cookie = R.make_cookie(secret, src_ip, src_port)
    nonce = seed("cookie reply nonce")[:24]
    reply = R.create_cookie_reply(RSP.public, msg1, cookie, nonce)
    assert R.consume_cookie_reply(RSP.public, msg1[116:132], reply) == cookie

    # The retry is a new initiation (new ephemeral) sent at the same wall
    # clock, so the Styx rule moves the timestamp one 2^24 ns step forward.
    ts2 = timestamps.next(*WALL)
    msg1b, st2, _, e_i2, msg2, rsp_sess, e_r, ini_sess = handshake(psk, "cookie retry", cookie=cookie, ts=ts2)
    assert msg1b[132:148] == R.mac(cookie, msg1b[:132])

    doc = common_header(
        "Responder under load: initiation without a cookie, cookie reply, "
        "retried initiation with mac2, response and transport keys."
    )
    doc.update({
        "identities": identities(),
        "psk": hx(psk),
        "initiation_without_cookie": initiation_record(msg1, st1, ts1, e_i1),
        "cookie_reply": {
            "cookie_secret": hx(secret),
            "source_ip": str(src_ip),
            "source_port": src_port,
            "cookie": hx(cookie),
            "key": hx(R.cookie_key(RSP.public)),
            "nonce": hx(nonce),
            "aad_mac1_of_answered_message": hx(msg1[116:132]),
            "message": hx(reply),
        },
        "initiation_with_cookie": initiation_record(msg1b, st2, ts2, e_i2),
        "response": response_record(msg2, rsp_sess, e_r),
        "transport_keys": transport(ini_sess),
    })
    return doc


def seq(n: int, label: str) -> bytes:
    """n deterministic bytes."""
    out = b""
    i = 0
    while len(out) < n:
        out += R.hash(f"styx primitive input {label} {i}".encode())
        i += 1
    return out[:n]


def primitives_case() -> dict:
    """§2.1 HASH, MAC, HMAC and KDF on edge-case lengths, for the C++ wrappers
    (M2). Values come from the standard library (hashlib, hmac) and are
    asserted equal to styxref's own definitions."""
    hashes = []
    for n in (0, 3, 63, 64, 65, 116, 1024):
        data = b"abc" if n == 3 else seq(n, "hash")
        out = hashlib.blake2s(data).digest()
        assert out == R.hash(data)
        hashes.append({"input": hx(data), "output": hx(out)})
    macs = []
    for klen in (16, 32):
        key = seq(klen, f"mac key {klen}")
        for n in (0, 1, 60, 64, 65, 116, 132):
            data = seq(n, f"mac {klen}")
            out = hashlib.blake2s(data, key=key, digest_size=16).digest()
            assert out == R.mac(key, data)
            macs.append({"key": hx(key), "input": hx(data), "output": hx(out)})
    hmacs = []
    for klen in (0, 32, 64, 65):
        key = seq(klen, f"hmac key {klen}")
        for n in (0, 1, 32, 33, 64, 65, 200):
            data = seq(n, f"hmac {klen}")
            out = std_hmac.new(key, data, hashlib.blake2s).digest()
            assert out == R.hmac(key, data)
            hmacs.append({"key": hx(key), "input": hx(data), "output": hx(out)})
    kdfs = []
    for n in (0, 32):
        key = seq(32, f"kdf key {n}")
        data = seq(n, "kdf input")
        t0 = std_hmac.new(key, data, hashlib.blake2s).digest()
        t1 = std_hmac.new(t0, b"\x01", hashlib.blake2s).digest()
        t2 = std_hmac.new(t0, t1 + b"\x02", hashlib.blake2s).digest()
        t3 = std_hmac.new(t0, t2 + b"\x03", hashlib.blake2s).digest()
        assert R.kdf(3, key, data) == (t1, t2, t3)
        kdfs.append({"key": hx(key), "input": hx(data), "t1": hx(t1), "t2": hx(t2), "t3": hx(t3)})
    return {
        "description": "Feature 1 section 2.1 HASH, MAC, HMAC and KDF on edge-case lengths.",
        "generator": "tools/refimpl/gen_vectors.py (Python hashlib and hmac, checked against styxref)",
        "hash": hashes,
        "mac": macs,
        "hmac": hmacs,
        "kdf": kdfs,
    }


def _cpp_ident(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def _cpp_scalar(value) -> tuple[str, str]:
    """(C++ type, literal) for a JSON scalar."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise TypeError(f"unsupported vector value {value!r}")
    if isinstance(value, int):
        return "std::uint64_t", f"{value}U"
    return "std::string_view", json.dumps(value)


def _cpp_emit(prefix: str, value, lines: list[str]) -> None:
    """Nested objects flatten into names joined with "__". A list of flat
    objects becomes a struct and a constexpr std::array of it; a list of
    scalars becomes a std::array."""
    if isinstance(value, dict):
        for k, v in value.items():
            _cpp_emit(f"{prefix}__{k}" if prefix else k, v, lines)
        return
    ident = _cpp_ident(prefix)
    if isinstance(value, list):
        if value and all(isinstance(v, dict) for v in value):
            fields = list(value[0].keys())
            if any(list(v.keys()) != fields for v in value):
                raise TypeError(f"{prefix}: list items differ in shape")
            types = [_cpp_scalar(value[0][f])[0] for f in fields]
            lines.append(f"struct {ident}_item {{")
            lines += [f"    {t} {_cpp_ident(f)};" for t, f in zip(types, fields)]
            lines.append("};")
            lines.append(f"inline constexpr std::array<{ident}_item, {len(value)}> {ident} = {{{{")
            for v in value:
                vals = []
                for t, f in zip(types, fields):
                    vt, lit = _cpp_scalar(v[f])
                    if vt != t:
                        raise TypeError(f"{prefix}.{f}: mixed types")
                    vals.append(lit)
                lines.append("    {" + ", ".join(vals) + "},")
            lines.append("}};")
        else:
            types = {_cpp_scalar(v)[0] for v in value} or {"std::string_view"}
            if len(types) != 1:
                raise TypeError(f"{prefix}: mixed types")
            lits = ", ".join(_cpp_scalar(v)[1] for v in value)
            lines.append(f"inline constexpr std::array<{types.pop()}, {len(value)}> {ident} = {{{lits}}};")
        return
    t, lit = _cpp_scalar(value)
    lines.append(f"inline constexpr {t} {ident} = {lit};")


def render_cpp(stem: str, doc: dict) -> str:
    lines = [
        f"// Generated by tools/refimpl/gen_vectors.py from {stem}.json. Do not edit:",
        "// change the generator and regenerate (docs/ENGINEERING.md, Testing).",
        "#pragma once",
        "",
        "#include <array>",
        "#include <cstdint>",
        "#include <string_view>",
        "",
        "// NOLINTBEGIN(readability-identifier-naming): names mirror the JSON keys.",
        f"namespace styx::vectors::{stem} {{",
        "",
    ]
    _cpp_emit("", doc, lines)
    lines += ["", f"}} // namespace styx::vectors::{stem}", "// NOLINTEND(readability-identifier-naming)", ""]
    return "\n".join(lines)


def render_all() -> dict[str, str]:
    docs = {
        "handshake_psk_zero": psk_case(bytes(32), "zero"),
        "handshake_psk_nonzero": psk_case(seed("preshared key"), "nonzero"),
        "handshake_cookie": cookie_case(),
        "primitives": primitives_case(),
    }
    out: dict[str, str | bytes] = {}
    for stem, doc in docs.items():
        out[f"{stem}.json"] = json.dumps(doc, indent=2) + "\n"
        out[f"generated/{stem}.hpp"] = render_cpp(stem, doc)
    # Seed inputs for the message-validator fuzz targets (fuzz/wire_fuzz.cpp):
    # one valid message of each type, so the fuzzers start from accepted
    # inputs instead of having to find the exact lengths and header words.
    z, c = docs["handshake_psk_zero"], docs["handshake_cookie"]
    seeds = {
        "initiation": z["initiation"]["message"],
        "response": z["response"]["message"],
        "cookie_reply": c["cookie_reply"]["message"],
    }
    for p in z["data"]:
        seeds[f"data_{p['direction']}_{p['counter']}"] = p["message"]
    for name, msg in seeds.items():
        out[f"generated/fuzz_seeds/{name}.bin"] = bytes.fromhex(msg)
    return out


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for name, content in render_all().items():
        path = OUT / name
        data = content if isinstance(content, bytes) else content.encode("utf-8")
        if check:
            if not path.exists() or path.read_bytes() != data:
                stale.append(name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    if stale:
        print("stale vectors: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
