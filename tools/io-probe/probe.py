#!/usr/bin/env python3
"""Feature 4 M0 kernel probes (D2, D3, D4, D6). Standard library only.

Run as root in a privileged container (tools/io-probe/run.sh); it creates
network namespaces, veth pairs and TUN devices, and needs `ethtool` for the
veth GRO and checksum-offload toggles. Prints one line per finding:

    D2a TUNSETOFFLOAD CSUM ... accepted

Nothing here is used by the engine. The decision files under docs/decisions/
quote this output.
"""

import array
import ctypes
import ctypes.util
import errno
import fcntl
import os
import socket
import struct
import subprocess
import sys
import threading
import time

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
CLONE_NEWNET = 0x40000000

# <linux/if_tun.h>
TUNSETIFF = 0x400454CA
TUNSETOFFLOAD = 0x400454D0
TUNSETVNETHDRSZ = 0x400454D8
TUNGETVNETHDRSZ = 0x800454D7
TUNSETVNETLE = 0x400454DC
TUNGETVNETLE = 0x800454DD
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
IFF_MULTI_QUEUE = 0x0100
IFF_VNET_HDR = 0x4000
TUN_F_CSUM = 0x01
TUN_F_TSO4 = 0x02
TUN_F_TSO6 = 0x04
TUN_F_TSO_ECN = 0x08
TUN_F_UFO = 0x10
TUN_F_USO4 = 0x20
TUN_F_USO6 = 0x40

# virtio-net header
F_NEEDS_CSUM = 1
F_DATA_VALID = 2
GSO_NONE, GSO_TCPV4, GSO_UDP, GSO_TCPV6, GSO_UDP_L4 = 0, 1, 3, 4, 5

SOL_UDP = 17
UDP_SEGMENT = 103
UDP_GRO = 104
SO_ATTACH_REUSEPORT_CBPF = 51


def out(tag, msg):
    print(f"{tag} {msg}", flush=True)


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
    return r.stdout


def netns_fd(name):
    return os.open(f"/run/netns/{name}", os.O_RDONLY)


class In:
    """Runs the with-block in network namespace `name` (this thread only)."""

    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.home = os.open("/proc/self/ns/net", os.O_RDONLY)
        fd = netns_fd(self.name)
        if libc.setns(fd, CLONE_NEWNET) != 0:
            raise OSError(ctypes.get_errno(), "setns")
        os.close(fd)

    def __exit__(self, *a):
        libc.setns(self.home, CLONE_NEWNET)
        os.close(self.home)


# --- checksums and packets ------------------------------------------------


def csum(data, seed=0):
    if len(data) % 2:
        data += b"\0"
    s = seed + sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def fold(s):
    return (~s) & 0xFFFF


def ip4(a):
    return socket.inet_aton(a)


def ipv4_hdr(src, dst, proto, payload_len, ident=0, df=True):
    total = 20 + payload_len
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000 if df else 0, 64, proto, 0,
                    ip4(src), ip4(dst))
    c = fold(csum(h))
    return h[:10] + struct.pack("!H", c) + h[12:]


def pseudo4(src, dst, proto, l4len):
    return csum(ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, l4len))


def tcp_hdr(sport, dport, seq, ack, flags, win=65535, opts=b""):
    off = (20 + len(opts)) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off << 4, flags, win, 0, 0) + opts


def tcp4(src, dst, sport, dport, seq, ack, flags, payload=b"", opts=b"", partial=False,
         bad=False, ident=0):
    t = tcp_hdr(sport, dport, seq, ack, flags, opts=opts)
    l4 = t + payload
    ps = pseudo4(src, dst, 6, len(l4))
    c = (ps & 0xFFFF) if partial else fold(csum(l4, ps))
    if partial:
        # CHECKSUM_PARTIAL: the field holds the folded pseudo-header sum.
        s = ps
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        c = s
    if bad:
        c ^= 0x5555
    l4 = t[:16] + struct.pack("!H", c) + t[18:] + payload
    return ipv4_hdr(src, dst, 6, len(l4), ident=ident) + l4


def udp4(src, dst, sport, dport, payload, bad=False):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = fold(csum(u, pseudo4(src, dst, 17, len(u)))) or 0xFFFF
    if bad:
        c ^= 0x5555
    u = u[:6] + struct.pack("!H", c) + u[8:]
    return ipv4_hdr(src, dst, 17, len(u)) + u


def vnet(flags=0, gso=GSO_NONE, hdr_len=0, gso_size=0, cstart=0, coff=0):
    return struct.pack("<BBHHHH", flags, gso, hdr_len, gso_size, cstart, coff)


def parse_vnet(b):
    return struct.unpack("<BBHHHH", b[:10])


def check_ipv4_tcp_udp(pkt):
    """True when the IPv4 header checksum and the TCP/UDP checksum verify."""
    ihl = (pkt[0] & 15) * 4
    if csum(pkt[:ihl]) != 0xFFFF:
        return False
    proto = pkt[9]
    total = struct.unpack("!H", pkt[2:4])[0]
    l4 = pkt[ihl:total]
    ps = csum(pkt[12:16] + pkt[16:20] + struct.pack("!BBH", 0, proto, len(l4)))
    return csum(l4, ps) == 0xFFFF


# --- TUN ------------------------------------------------------------------


def tun_open(name, flags=IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH22x", name.encode(), flags)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    return fd


def ioctl_int(fd, req, val):
    try:
        fcntl.ioctl(fd, req, struct.pack("i", val) if req != TUNSETOFFLOAD else val)
        return "accepted"
    except OSError as e:
        return f"refused ({errno.errorcode.get(e.errno, e.errno)})"


def d2_flags():
    name = "styxp0"
    fd = tun_open(name)
    for label, f in [("CSUM", TUN_F_CSUM), ("CSUM|TSO4", TUN_F_CSUM | TUN_F_TSO4),
                     ("CSUM|TSO6", TUN_F_CSUM | TUN_F_TSO6),
                     ("CSUM|USO4", TUN_F_CSUM | TUN_F_USO4),
                     ("CSUM|USO6", TUN_F_CSUM | TUN_F_USO6),
                     ("CSUM|USO4|USO6", TUN_F_CSUM | TUN_F_USO4 | TUN_F_USO6),
                     ("CSUM|TSO4|TSO6|USO4|USO6",
                      TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6),
                     ("TSO4 without CSUM", TUN_F_TSO4), ("0", 0)]:
        out("D2a", f"TUNSETOFFLOAD {label}: {ioctl_int(fd, TUNSETOFFLOAD, f)}")
    # (b) four queues, header size 10 on each.
    fds = [fd] + [tun_open(name) for _ in range(3)]
    res = []
    for q in fds:
        r = ioctl_int(q, TUNSETVNETHDRSZ, 10)
        got = struct.unpack("i", fcntl.ioctl(q, TUNGETVNETHDRSZ, struct.pack("i", 0)))[0]
        res.append(f"{r}/{got}")
    out("D2b", f"TUNSETVNETHDRSZ 10 on 4 queues: {', '.join(res)}")
    # (c) byte order.
    r = ioctl_int(fd, TUNSETVNETLE, 1)
    try:
        le = struct.unpack("i", fcntl.ioctl(fd, TUNGETVNETLE, struct.pack("i", 0)))[0]
    except OSError as e:
        le = f"TUNGETVNETLE refused ({errno.errorcode.get(e.errno)})"
    out("D2c", f"host byte order {sys.byteorder}; TUNSETVNETLE 1: {r}; TUNGETVNETLE: {le}")
    for q in fds:
        os.close(q)


def d6_txqueue():
    """TUN transmit queue: qdisc, txqueuelen, and what happens when no one reads."""
    sh("ip netns add d6")
    with In("d6"):
        sh("ip link set lo up")
        fd = tun_open("styxq0", IFF_TUN | IFF_NO_PI)
        sh("ip addr add 10.66.0.1/24 dev styxq0 && ip link set styxq0 up")
        info = sh("ip -d link show styxq0")
        qlen = info.split("qlen ")[1].split()[0] if "qlen " in info else "?"
        qdisc = sh("tc qdisc show dev styxq0").strip()
        out("D6", f"default txqueuelen {qlen}; qdisc: {qdisc}")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setblocking(False)
        sent = blocked = 0
        for _ in range(5000):
            try:
                s.sendto(b"x" * 1000, ("10.66.0.2", 9))
                sent += 1
            except BlockingIOError:
                blocked += 1
        time.sleep(0.2)
        st = sh("ip -s -s link show styxq0")
        tx = st.split("TX:")[1].split("\n")[1].split()
        q = sh("tc -s qdisc show dev styxq0")
        out("D6", f"5000 x 1000 B sent to an unread TUN: sendto ok {sent}, EAGAIN {blocked}; "
            f"link TX packets {tx[1]} dropped {tx[3]}")
        out("D6", "qdisc stats: " + " | ".join(l.strip() for l in q.splitlines() if l.strip()))
        # Drain the device's ring: how many did the TUN hold?
        os.set_blocking(fd, False)
        held = 0
        while True:
            try:
                os.read(fd, 2000)
                held += 1
            except BlockingIOError:
                break
        out("D6", f"packets held in the TUN ring (read back): {held}")
        os.close(fd)
    sh("ip netns del d6")


# --- D2 (d)(e)(f): TCP through a TUN with offloads --------------------------


class FakePeer:
    """The far end of a TCP connection through a TUN: answers the SYN, then
    ACKs everything so the sender keeps going. Records each read's vnet
    header and length."""

    def __init__(self, fd, me, peer, port):
        self.fd, self.me, self.peer, self.port = fd, me, peer, port
        self.reads = []
        self.stop = False
        self.bytes = 0

    def run(self):
        isn = 1000
        while not self.stop:
            try:
                b = os.read(self.fd, 70000)
            except BlockingIOError:
                time.sleep(0.0005)
                continue
            vh = parse_vnet(b)
            pkt = b[10:]
            if len(pkt) < 40 or pkt[0] >> 4 != 4 or pkt[9] != 6:
                continue
            ihl = (pkt[0] & 15) * 4
            sport, dport, seq, ack, offb, flags = struct.unpack("!HHIIBB", pkt[ihl:ihl + 14])
            if dport != self.port:
                continue
            doff = (offb >> 4) * 4
            total = struct.unpack("!H", pkt[2:4])[0]
            plen = total - ihl - doff
            self.reads.append((vh, len(pkt), plen))
            if flags & 0x02:  # SYN
                # MSS 1380, window scale 7.
                opts = struct.pack("!BBH", 2, 4, 1380) + struct.pack("!BBBB", 1, 3, 3, 7)
                p = tcp4(self.peer, self.me, self.port, sport, isn, seq + 1, 0x12, opts=opts)
                os.write(self.fd, vnet() + p)
                continue
            if plen > 0:
                self.bytes += plen
                p = tcp4(self.peer, self.me, self.port, sport, isn + 1, seq + plen, 0x10)
                os.write(self.fd, vnet() + p)


def d2_tcp_sizes(offload_flags, label, forward=False):
    """(d): super-packet sizes one TCP flow produces through the TUN."""
    sh("ip netns add d2")
    if forward:
        sh("ip netns add d2src")
    try:
        with In("d2"):
            sh("ip link set lo up")
            fd = tun_open("styxt0")
            fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack("i", 10))
            fcntl.ioctl(fd, TUNSETOFFLOAD, offload_flags)
            sh("ip addr add 10.77.0.1/24 dev styxt0 && ip link set styxt0 up")
            os.set_blocking(fd, False)
            if forward:
                sh("sysctl -qw net.ipv4.ip_forward=1")
                sh("ip link add vf0 type veth peer name vf1 netns d2src")
                sh("ip addr add 10.78.0.1/24 dev vf0 && ip link set vf0 up")
                sh("ethtool -K vf0 gro on >/dev/null")
        if forward:
            with In("d2src"):
                sh("ip link set lo up && ip addr add 10.78.0.2/24 dev vf1 && ip link set vf1 up")
                sh("ip route add 10.77.0.0/24 via 10.78.0.1")
        peer = FakePeer(fd, "10.78.0.2" if forward else "10.77.0.1", "10.77.0.2", 5001)
        t = threading.Thread(target=peer.run)
        with In("d2"):
            t.start()
        with In("d2src" if forward else "d2"):
            c = socket.create_connection(("10.77.0.2", 5001), timeout=5)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
            chunk = b"\xa5" * 65536
            deadline = time.time() + 2
            sent = 0
            while time.time() < deadline and sent < 64 << 20:
                sent += c.send(chunk)
            time.sleep(0.2)
            c.close()
        peer.stop = True
        t.join()
        data = [r for r in peer.reads if r[2] > 0]
        kinds = {}
        for vh, ln, plen in data:
            key = (vh[1], vh[3])
            kinds.setdefault(key, []).append(plen)
        sizes = sorted(plen for _, _, plen in data)
        big = [s for s in sizes if s > 1380]
        out("D2d", f"{label}: {len(data)} data reads, {peer.bytes} payload bytes; "
            f"reads > MSS: {len(big)}; largest payload {sizes[-1] if sizes else 0}; "
            f"median {sizes[len(sizes)//2] if sizes else 0}")
        for (gso, gsz), v in sorted(kinds.items()):
            out("D2d", f"{label}:   gso_type {gso} gso_size {gsz}: {len(v)} reads, "
                f"payload {min(v)}..{max(v)}")
        flags = {vh[0] for vh, _, _ in data}
        out("D2d", f"{label}:   vnet flags seen on data reads: {sorted(flags)}")
        os.close(fd)
    finally:
        sh("ip netns del d2", check=False)
        if forward:
            sh("ip netns del d2src", check=False)


WIRE_OFFLOADS = "tso off gso off tx off"


def d2_write_paths():
    """(e) DATA_VALID on a single written packet; (f) a coalesced TCP packet
    written with NEEDS_CSUM and GSO, delivered locally and forwarded."""
    sh("ip netns add w")
    sh("ip netns add wdst")
    try:
        with In("w"):
            sh("ip link set lo up")
            fd = tun_open("styxw0")
            fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack("i", 10))
            fcntl.ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)
            sh("ip addr add 10.88.0.1/24 dev styxw0 && ip link set styxw0 up")
            sh("sysctl -qw net.ipv4.ip_forward=1")
            sh("sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.styxw0.rp_filter=0")
            sh("ip link add wv0 type veth peer name wv1 netns wdst")
            sh("ip addr add 10.89.0.1/24 dev wv0 && ip link set wv0 up")
            # A veth carries a GSO packet across whole; with these off the
            # kernel segments and checksums in software before wv0, as it
            # would for a NIC without the offloads, so the capture on wv1
            # sees what a wire would.
            sh(f"ethtool -K wv0 {WIRE_OFFLOADS} >/dev/null")
            os.set_blocking(fd, False)
        with In("wdst"):
            sh("ip link set lo up && ip addr add 10.89.0.2/24 dev wv1 && ip link set wv1 up")
            sh("ip route add 10.88.0.0/24 via 10.89.0.1")
            sh("ethtool -K wv1 gro off >/dev/null")
        # (e) UDP to a local socket: bad checksum with and without DATA_VALID.
        with In("w"):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind(("10.88.0.1", 7000))
            u.settimeout(0.3)
            for label, flags, bad in [("good checksum, flags 0", 0, False),
                                      ("bad checksum, flags 0", 0, True),
                                      ("bad checksum, DATA_VALID", F_DATA_VALID, True)]:
                p = udp4("10.88.0.2", "10.88.0.1", 7001, 7000, b"probe", bad=bad)
                os.write(fd, vnet(flags) + p)
                try:
                    u.recv(100)
                    got = "delivered"
                except socket.timeout:
                    got = "dropped"
                out("D2e", f"single UDP written to the TUN, {label}: {got}")
        # (f) forwarded: a 3-segment TCPv4 super-packet to 10.89.0.2, captured on wv1.
        with In("wdst"):
            cap = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
            cap.bind(("wv1", 0x0800))
            cap.settimeout(0.5)
        mss = 1000
        payload = bytes(range(256)) * 12  # 3072 bytes: 3 segments of <= 1000 + 72
        payload = payload[:3 * mss - 50]
        for gso, label in [(GSO_TCPV4, "TCPv4")]:
            p = tcp4("10.88.0.2", "10.89.0.2", 40000, 5555, 7777, 1, 0x18, payload,
                     partial=True, ident=0x100)
            os.write(fd, vnet(F_NEEDS_CSUM, gso, 40, mss, 20, 16) + p)
            segs = []
            try:
                while True:
                    segs.append(cap.recv(70000))
            except socket.timeout:
                pass
            segs = [s for s in segs if s[9] == 6]
            ok = all(check_ipv4_tcp_udp(s) for s in segs)
            ids = [struct.unpack("!H", s[4:6])[0] for s in segs]
            plens = [struct.unpack("!H", s[2:4])[0] - 40 for s in segs]
            psh = [bool(s[33] & 0x08) for s in segs]
            out("D2f", f"forwarded {label} super-packet ({len(payload)} B, gso_size {mss}): "
                f"{len(segs)} segments on the wire, payloads {plens}, checksums "
                f"{'all valid' if ok else 'INVALID'}, IP IDs {[hex(i) for i in ids]}, "
                f"PSH {psh}")
        # (f) forwarded UDP_L4 (USO) when accepted.
        try:
            fcntl.ioctl(fd, TUNSETOFFLOAD,
                        TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6)
            gsz = 500
            body = b"u" * (gsz * 3 - 20)
            l4len = 8 + len(body)
            ps = pseudo4("10.88.0.2", "10.89.0.2", 17, l4len)
            while ps >> 16:
                ps = (ps & 0xFFFF) + (ps >> 16)
            udp = struct.pack("!HHHH", 40001, 5556, l4len, ps) + body
            p = ipv4_hdr("10.88.0.2", "10.89.0.2", 17, len(udp)) + udp
            os.write(fd, vnet(F_NEEDS_CSUM, GSO_UDP_L4, 28, gsz, 20, 6) + p)
            segs = []
            try:
                while True:
                    segs.append(cap.recv(70000))
            except socket.timeout:
                pass
            segs = [s for s in segs if s[9] == 17]
            ok = all(check_ipv4_tcp_udp(s) for s in segs)
            out("D2f", f"forwarded UDP_L4 super-packet ({len(body)} B, gso_size {gsz}): "
                f"{len(segs)} datagrams, sizes "
                f"{[struct.unpack('!H', s[24:26])[0] - 8 for s in segs]}, checksums "
                f"{'all valid' if ok else 'INVALID'}")
        except OSError as e:
            out("D2f", f"UDP_L4 write skipped: {e}")
        # (f) local delivery: a TCP server in w gets a coalesced write from
        # a fake client after a fake handshake.
        with In("w"):
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("10.88.0.1", 6000))
            srv.listen(1)
            srv.settimeout(1)
            c_isn = 5000
            os.write(fd, vnet() + tcp4("10.88.0.2", "10.88.0.1", 41000, 6000, c_isn, 0, 0x02,
                                       opts=struct.pack("!BBH", 2, 4, 1000)))
            synack = None
            t_end = time.time() + 1
            while time.time() < t_end and synack is None:
                try:
                    b = os.read(fd, 70000)[10:]
                    if b[9] == 6 and b[33] & 0x12 == 0x12:
                        synack = b
                except BlockingIOError:
                    time.sleep(0.001)
            if synack is None:
                out("D2f", "local delivery: no SYN-ACK")
            else:
                s_isn = struct.unpack("!I", synack[24:28])[0]
                os.write(fd, vnet() + tcp4("10.88.0.2", "10.88.0.1", 41000, 6000, c_isn + 1,
                                           s_isn + 1, 0x10))
                conn, _ = srv.accept()
                conn.settimeout(1)
                p = tcp4("10.88.0.2", "10.88.0.1", 41000, 6000, c_isn + 1, s_isn + 1, 0x18,
                         payload, partial=True)
                os.write(fd, vnet(F_NEEDS_CSUM, GSO_TCPV4, 40, 1000, 20, 16) + p)
                got = b""
                try:
                    while len(got) < len(payload):
                        d = conn.recv(70000)
                        if not d:
                            break
                        got += d
                except socket.timeout:
                    pass
                out("D2f", f"local delivery of a coalesced TCPv4 write ({len(payload)} B): "
                    f"received {len(got)} B, {'intact' if got == payload else 'MISMATCH'}")
        os.close(fd)
    finally:
        sh("ip netns del w", check=False)
        sh("ip netns del wdst", check=False)


# --- D3: UDP GRO with reuseport steering ----------------------------------


def steering_cbpf(workers):
    # Feature 2 §3.2, as src/styx/os/reuseport_bpf.cpp builds it.
    BPF_LD, BPF_W, BPF_B, BPF_ABS = 0x00, 0x00, 0x10, 0x20
    BPF_JMP, BPF_JEQ, BPF_K = 0x05, 0x10, 0x00
    BPF_ALU, BPF_MOD, BPF_RET, BPF_A = 0x04, 0x90, 0x06, 0x10
    prog = [
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 0x04000000),
        (BPF_LD | BPF_B | BPF_ABS, 0, 0, 4),
        (BPF_ALU | BPF_MOD | BPF_K, 0, 0, workers),
        (BPF_RET | BPF_A, 0, 0, 0),
        (BPF_RET | BPF_K, 0, 0, 0xFFFFFFFF),
    ]
    raw = b"".join(struct.pack("HBBI", *i) for i in prog)
    buf = ctypes.create_string_buffer(raw)
    fprog = struct.pack("HL", len(prog), ctypes.addressof(buf))
    return fprog, buf


def data_msg(index, length, fill=0):
    # type 4, three zeros, receiver index (little-endian), counter, body.
    m = struct.pack("<I I Q", 4, index, 0) + bytes([fill]) * (length - 16)
    return m[:length]


def recv_all(socks, timeout=0.3):
    """Every message on every socket: (socket index, length, gro segment size)."""
    got = []
    end = time.time() + timeout
    while time.time() < end:
        idle = True
        for i, s in enumerate(socks):
            try:
                data, anc, flags, _ = s.recvmsg(70000, socket.CMSG_SPACE(4), socket.MSG_DONTWAIT)
            except BlockingIOError:
                continue
            idle = False
            seg = None
            for lvl, typ, cd in anc:
                if lvl == SOL_UDP and typ == UDP_GRO:
                    seg = struct.unpack("i", cd[:4])[0]
            got.append((i, len(data), seg, data[:8]))
        if idle:
            time.sleep(0.005)
    return got


def d3_d4():
    sh("ip netns add ga")
    sh("ip netns add gb")
    try:
        with In("ga"):
            sh("ip link set lo up")
            sh("ip link add ga0 type veth peer name gb0 netns gb")
            sh("ip addr add 10.99.0.1/24 dev ga0 && ip link set ga0 up")
        with In("gb"):
            sh("ip link set lo up && ip addr add 10.99.0.2/24 dev gb0")
            # veth runs NAPI (and so GRO) on receive only with GRO enabled
            # before the link comes up; threaded NAPI batches a burst.
            sh("ethtool -K gb0 gro on >/dev/null && ip link set gb0 up")
            sh("echo 1 > /sys/class/net/gb0/threaded", check=False)
            feats = sh("ethtool -k gb0 | grep -E 'generic-receive-offload|rx-gro-list|"
                       "rx-udp-gro-forwarding'").strip().replace("\n", "; ")
            out("D3", f"veth defaults: {feats}")
            sh("ethtool -K gb0 gro on >/dev/null")
            # veth needs XDP or NAPI for GRO on received skbs: threaded NAPI
            # is the documented switch (record whether it is needed).
            workers = 4
            fprog, keep = steering_cbpf(workers)
            socks = []
            for i in range(workers):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                s.bind(("10.99.0.2", 51820))
                socks.append(s)
            socks[0].setsockopt(socket.SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, fprog)
        with In("ga"):
            tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            tx.bind(("10.99.0.1", 40000))
            tx.connect(("10.99.0.2", 51820))

        def burst(msgs, gso=None):
            with In("ga"):
                if gso:
                    tx.sendmsg([b"".join(msgs)], [(SOL_UDP, UDP_SEGMENT, struct.pack("H", gso))])
                else:
                    for m in msgs:
                        tx.send(m)

        def show(tag, got):
            summary = [(i, n, seg, d[0], d[4]) for i, n, seg, d in got]
            out(tag, f"{len(got)} reads: " + ", ".join(
                f"sock{i} len {n} seg {seg} type {t} idx {x}" for i, n, seg, t, x in summary[:12])
                + (" ..." if len(summary) > 12 else ""))

        for gro_on in ("all", "none", "only0"):
            with In("gb"):
                for i, s in enumerate(socks):
                    on = gro_on == "all" or (gro_on == "only0" and i == 0)
                    s.setsockopt(SOL_UDP, UDP_GRO, 1 if on else 0)
            # (a)(b): a GSO burst of 8 data messages for receiver index 6
            # (worker 6 % 4 = 2), sent with UDP_SEGMENT so it crosses the
            # veth as one GSO packet.
            burst([data_msg(6, 1200)] * 8, gso=1200)
            with In("gb"):
                show(f"D3abc UDP_GRO on {gro_on}: GSO burst x8 idx 6 ->", recv_all(socks))
            # Individually sent datagrams: does veth GRO merge them?
            burst([data_msg(5, 1200)] * 8)
            with In("gb"):
                show(f"D3abc UDP_GRO on {gro_on}: 8 single sends idx 5 ->", recv_all(socks))
        with In("gb"):
            for s in socks:
                s.setsockopt(SOL_UDP, UDP_GRO, 1)
        # (d) the largest batch: 64 and 128 segments of 1200 in one GSO send.
        for n in (64, 128):
            try:
                burst([data_msg(7, 1000)] * n, gso=1000)
                with In("gb"):
                    got = recv_all(socks)
                out("D3d", f"GSO send of {n} x 1000: {len(got)} reads, segments per read "
                    f"{[g[1] // g[2] if g[2] else 1 for g in got][:10]}")
            except OSError as e:
                out("D3d", f"GSO send of {n} x 1000 refused: {e}")
        # (e) short trailing datagram and a different size.
        burst([data_msg(6, 1200)] * 4 + [data_msg(6, 300)], gso=1200)
        with In("gb"):
            show("D3e short trailing in one GSO send ->", recv_all(socks))
        burst([data_msg(6, 1200)] * 4 + [data_msg(6, 300)] + [data_msg(6, 1200)] * 2)
        with In("gb"):
            show("D3e singles 4x1200, 300, 2x1200 ->", recv_all(socks))
        # (d)(e)(f) again with one sendmmsg per pattern (tools/io-probe/burst.c),
        # so veth GRO (NAPI) sees the datagrams in one poll.
        def cburst(repeat, *pattern):
            with In("ga"):
                sh(f"/tmp/burst 10.99.0.2 51820 40001 {repeat} {' '.join(pattern)}")
            with In("gb"):
                return recv_all(socks, 0.2)

        got = cburst(64, "1200:4:6")
        out("D3d", f"sendmmsg 64 x 1200 (idx 6): {len(got)} reads, segments per read "
            f"{[g[1] // g[2] if g[2] else 1 for g in got][:16]}, sockets {sorted({g[0] for g in got})}")
        got = cburst(4, "1200:4:6", "1200:4:6", "1200:4:6", "300:4:6", "1200:4:6")
        out("D3e", "sendmmsg (1200 x3, 300, 1200) x4: reads "
            + ", ".join(f"sock{g[0]} len {g[1]} seg {g[2]}" for g in got))
        got = cburst(200, "148:1", "80:4:6")
        merged = [g for g in got if g[2] and g[1] > g[2]]
        led = [g for g in merged if g[3][0] == 1]
        wrong = [g for g in led if g[0] != 6 % 4]
        out("D3f", f"sendmmsg 200 x (148-byte initiation, 80-byte data idx 6): {len(got)} reads, "
            f"{len(merged)} merged, {len(led)} led by the initiation, {len(wrong)} of those on a "
            f"socket other than the data's owner (sock2)")
        # (f) a handshake message then short data from the same address.
        hs = struct.pack("<I", 1) + b"\x11" * 144  # initiation, 148 bytes
        lead = merged = 0
        for _ in range(200):
            burst([hs, data_msg(6, 80)])
            with In("gb"):
                got = recv_all(socks, 0.02)
            for i, n, seg, d in got:
                if seg and n > seg:
                    merged += 1
                    if d[0] == 1:
                        lead += 1
        out("D3f", f"200 x (148-byte initiation, 80-byte data) sent back to back: "
            f"{merged} arrived merged in one read, {lead} of them led by the initiation")

        # D4: UDP GSO limits on veth.
        for n in (64, 65, 127, 128, 129):
            try:
                with In("ga"):
                    tx.sendmsg([b"z" * (100 * n)], [(SOL_UDP, UDP_SEGMENT, struct.pack("H", 100))])
                r = "accepted"
            except OSError as e:
                r = f"refused ({errno.errorcode.get(e.errno)})"
            out("D4", f"UDP_SEGMENT 100 x {n} segments: {r}")
        with In("gb"):
            recv_all(socks, 0.1)
        for total in (65000, 65507, 65508, 70000):
            try:
                with In("ga"):
                    tx.sendmsg([b"z" * total], [(SOL_UDP, UDP_SEGMENT, struct.pack("H", 1400))])
                r = "accepted"
            except OSError as e:
                r = f"refused ({errno.errorcode.get(e.errno)})"
            out("D4", f"UDP_SEGMENT 1400, {total} bytes in one send: {r}")
        with In("ga"):
            sh("ethtool -K ga0 tx off >/dev/null")
            try:
                tx.sendmsg([b"z" * 4000], [(SOL_UDP, UDP_SEGMENT, struct.pack("H", 1000))])
                r = "accepted"
            except OSError as e:
                r = f"refused ({errno.errorcode.get(e.errno)})"
            out("D4", f"UDP_SEGMENT with tx checksum offload off on the veth: {r}")
            sh("ethtool -K ga0 tx on >/dev/null")
    finally:
        sh("ip netns del ga", check=False)
        sh("ip netns del gb", check=False)


def main():
    out("env", f"kernel {os.uname().release}")
    steps = sys.argv[1:] or ["d2flags", "d6", "d2d", "d2write", "d3d4"]
    for step in steps:
        try:
            if step == "d2flags":
                d2_flags()
            elif step == "d6":
                d6_txqueue()
            elif step == "d2d":
                all_f = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6
                d2_tcp_sizes(all_f, "local TCP, offloads on")
                d2_tcp_sizes(0, "local TCP, offloads off")
                d2_tcp_sizes(all_f, "forwarded TCP (veth GRO on), offloads on", forward=True)
            elif step == "d2write":
                d2_write_paths()
            elif step == "d3d4":
                d3_d4()
        except Exception as e:  # report and go on to the next probe
            out(step, f"FAILED: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
