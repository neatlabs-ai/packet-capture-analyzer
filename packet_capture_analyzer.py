#!/usr/bin/env python3
"""
NEATLABS(TM) Packet Capture Analyzer v3

Drop in a packet capture. Get the findings that matter, what they mean,
what to do next, and a Wireshark filter to prove each one.

One file. No dependencies. Nothing leaves your computer.

    python packet_capture_analyzer.py                     open the app in your browser
    python packet_capture_analyzer.py capture.pcap        analyze and write an HTML report
    python packet_capture_analyzer.py --demo              try it on a built-in sample

Security 360, LLC DBA NEATLABS. MIT License. https://neatlabs.ai
"""
from __future__ import annotations

import argparse
import base64
import binascii
import csv
import gzip
import hashlib
import html
import ipaddress
import json
import math
import os
import random
import re
import secrets
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, Iterator, List, Optional, Tuple

__version__ = "3.0.0"
TOOL = "NEATLABS\u2122 Packet Capture Analyzer"
REPO = "https://github.com/neatlabs-ai/packet-capture-analyzer"


class CaptureError(ValueError):
    """The file is not a capture we can read. The message is safe to show a user."""


# ---------------------------------------------------------------------------
# Reading capture files (pcap, pcapng, gzip), one packet at a time
# ---------------------------------------------------------------------------

MAX_PACKET = 1 << 20          # anything larger means the file is damaged
MAX_BLOCK = 64 << 20

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6, 0), b"\xa1\xb2\xc3\xd4": (">", 1e-6, 0),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9, 0), b"\xa1\xb2\x3c\x4d": (">", 1e-9, 0),
    b"\x34\xcd\xb2\xa1": ("<", 1e-6, 8), b"\xa1\xb2\xcd\x34": (">", 1e-6, 8),
}


class CaptureReader:
    """Iterate (timestamp, link_type, data, wire_length) from a capture file."""

    def __init__(self, path: str):
        self.path = path
        self.format = ""
        self.warnings: List[str] = []

    def _read(self, f, n: int) -> bytes:
        try:
            return f.read(n)
        except (EOFError, OSError, gzip.BadGzipFile if hasattr(gzip, "BadGzipFile") else OSError,
                __import__("zlib").error):
            self._warn("The compressed file is damaged or cut short. Results cover the readable part.")
            return b""

    def _warn(self, msg: str) -> None:
        if not any(w == msg or (w.endswith("part.") and "middle" in msg) for w in self.warnings):
            self.warnings.append(msg)

    def __iter__(self) -> Iterator[Tuple[float, int, bytes, int]]:
        with open(self.path, "rb") as raw:
            head = raw.read(2)
            raw.seek(0)
            f = gzip.GzipFile(fileobj=raw) if head == b"\x1f\x8b" else raw
            magic = self._read(f, 4)
            if not magic:
                raise CaptureError("This file is empty.")
            if magic in PCAP_MAGICS:
                yield from self._pcap(f, magic)
            elif magic == b"\x0a\x0d\x0d\x0a":
                yield from self._pcapng(f)
            else:
                more = magic + self._read(f, 200)
                if more and all(b in (9, 10, 13) or 32 <= b < 127 for b in more):
                    raise CaptureError("This is a text file, not a packet capture. In Wireshark use "
                                       "File > Save As and choose pcap or pcapng.")
                raise CaptureError("This is not a pcap or pcapng file.")

    def _pcap(self, f, magic: bytes):
        end, res, extra = PCAP_MAGICS[magic]
        self.format = "pcap"
        hdr = self._read(f, 20)
        if len(hdr) < 20:
            raise CaptureError("The capture header is incomplete.")
        link = struct.unpack(end + "I", hdr[16:20])[0] & 0x0FFFFFFF
        rec = struct.Struct(end + "IIII")
        while True:
            h = self._read(f, 16)
            if len(h) < 16:
                if h:
                    self._warn("The file ends in the middle of a packet. Results cover everything before that.")
                return
            sec, frac, cap, wire = rec.unpack(h)
            if cap > MAX_PACKET:
                self._warn("The file is damaged part-way through. Results cover everything before that.")
                return
            if extra:
                self._read(f, extra)
            data = self._read(f, cap)
            if len(data) < cap:
                self._warn("The file ends in the middle of a packet. Results cover everything before that.")
                return
            yield sec + frac * res, link, data, max(wire, cap)

    def _pcapng(self, f):
        self.format = "pcapng"
        end = "<"
        ifaces: List[Tuple[int, float, int, float]] = []
        btype_raw = b"\x0a\x0d\x0d\x0a"
        last_ts = 0.0
        while True:
            rest = self._read(f, 4)
            if len(rest) < 4:
                if btype_raw and rest:
                    self._warn("The file ends in the middle of a block. Results cover everything before that.")
                return
            if btype_raw == b"\x0a\x0d\x0d\x0a":
                bom = self._read(f, 4)
                if bom == b"\x4d\x3c\x2b\x1a":
                    end = "<"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    end = ">"
                else:
                    self._warn("The file is damaged part-way through. Results cover everything before that.")
                    return
                ifaces = []
                blen = struct.unpack(end + "I", rest)[0]
                taken, btype = 12, 0x0A0D0D0A
            else:
                btype, blen = struct.unpack(end + "II", btype_raw + rest)
                taken = 8
            if blen < 12 or blen > MAX_BLOCK or blen % 4:
                self._warn("The file is damaged part-way through. Results cover everything before that.")
                return
            body = self._read(f, blen - taken)
            if len(body) < blen - taken:
                self._warn("The file ends in the middle of a block. Results cover everything before that.")
                return
            body = body[:-4]
            if btype == 1 and len(body) >= 8:
                link, _, snap = struct.unpack(end + "HHI", body[:8])
                res, off = self._if_options(body[8:], end)
                ifaces.append((link, res, snap, off))
            elif btype in (6, 2) and len(body) >= 20:
                if btype == 6:
                    iface, hi, lo, cap, wire = struct.unpack(end + "IIIII", body[:20])
                else:
                    iface, _, hi, lo, cap, wire = struct.unpack(end + "HHIIII", body[:20])
                if iface < len(ifaces) and cap <= len(body) - 20:
                    link, res, _, off = ifaces[iface]
                    last_ts = ((hi << 32) | lo) * res + off
                    yield last_ts, link, body[20:20 + cap], max(wire, cap)
                else:
                    self._warn("Some packets in the file are damaged and were skipped.")
            elif btype == 3 and len(body) >= 4 and ifaces:
                wire = struct.unpack(end + "I", body[:4])[0]
                cap = min(wire, len(body) - 4, ifaces[0][2] or wire)
                self._warn("Some packets have no timestamp, so timing-based checks are limited.")
                yield last_ts, ifaces[0][0], body[4:4 + cap], wire
            btype_raw = self._read(f, 4)
            if len(btype_raw) < 4:
                return

    @staticmethod
    def _if_options(d: bytes, end: str) -> Tuple[float, float]:
        res, off, i = 1e-6, 0.0, 0
        while i + 4 <= len(d):
            code, ln = struct.unpack(end + "HH", d[i:i + 4])
            val = d[i + 4:i + 4 + ln]
            if code == 0:
                break
            if code == 9 and val:
                res = 2.0 ** -(val[0] & 0x7F) if val[0] & 0x80 else 10.0 ** -val[0]
            elif code == 14 and len(val) == 8:
                off = float(struct.unpack(end + "q", val)[0])
            i += 4 + ln + (-ln % 4)
        return res, off


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------

TCP, UDP, ICMP, ICMP6 = 6, 17, 1, 58
FIN, SYN, RST, ACK = 1, 2, 4, 16
PROTO = {1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP",
         51: "AH", 58: "ICMPv6", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}
_H, _HH = struct.Struct("!H"), struct.Struct("!HH")
_TCPH = struct.Struct("!HHIIBB")


class Pkt:
    __slots__ = ("ts", "wire", "src", "dst", "proto", "sport", "dport", "flags", "seq", "payload",
                 "plen", "smac", "arp", "icmp", "frag", "tunnel", "later_frag")

    def __init__(self, ts: float, wire: int):
        self.ts, self.wire = ts, wire
        self.src = self.dst = self.smac = self.tunnel = ""
        self.proto = self.sport = self.dport = self.flags = self.seq = self.plen = 0
        self.payload = b""
        self.arp = self.icmp = self.frag = None
        self.later_frag = False


@lru_cache(maxsize=65536)
def ip_text(raw: bytes) -> str:
    return "%d.%d.%d.%d" % tuple(raw) if len(raw) == 4 else str(ipaddress.IPv6Address(raw))


def mac_text(raw: bytes) -> str:
    return ":".join("%02x" % b for b in raw)


SUPPORTED_LINKS = {0, 1, 9, 12, 14, 101, 108, 113, 228, 229, 276}


def decode(ts: float, link: int, d: bytes, wire: int) -> Pkt:
    """Decode one frame. Never raises on hostile input; unknown layers are left blank."""
    p = Pkt(ts, wire)
    try:
        if link == 1:
            _ether(p, d, 0, 0)
        elif link in (12, 14, 101, 228, 229):
            if d:
                _ip(p, d, 0, 0)
        elif link == 9:
            o = 2 if d[:2] == b"\xff\x03" else 0
            if d[o:o + 2] in (b"\x00\x21", b"\x00\x57"):
                _ip(p, d, o + 2, 0)
        elif link in (0, 108):
            _ip(p, d, 4, 0)
        elif link == 113:
            p.smac = mac_text(d[6:12])
            _ethertype(p, _H.unpack_from(d, 14)[0], d, 16, 0)
        elif link == 276:
            p.smac = mac_text(d[12:18])
            _ethertype(p, _H.unpack_from(d, 0)[0], d, 20, 0)
    except (struct.error, IndexError, ValueError):
        pass
    return p


def _ether(p: Pkt, d: bytes, off: int, depth: int) -> None:
    et = _H.unpack_from(d, off + 12)[0]
    if not depth:
        p.smac = mac_text(d[off + 6:off + 12])
    _ethertype(p, et, d, off + 14, depth)


def _ethertype(p: Pkt, et: int, d: bytes, off: int, depth: int) -> None:
    for _ in range(8):
        if et in (0x8100, 0x88A8, 0x9100):
            et = _H.unpack_from(d, off + 2)[0]
            off += 4
        elif et == 0x8847:
            while not d[off + 2] & 1:
                off += 4
            off += 4
            et = 0x0800
        elif et == 0x8864:
            ppp = _H.unpack_from(d, off + 6)[0]
            et = {0x21: 0x0800, 0x57: 0x86DD}.get(ppp, 0)
            off += 8
        else:
            break
    if et <= 1500 and d[off:off + 3] == b"\xaa\xaa\x03":          # LLC/SNAP framing
        et = _H.unpack_from(d, off + 6)[0]
        off += 8
    if et in (0x0800, 0x86DD):
        _ip(p, d, off, depth)
    elif et == 0x0806 and not depth and d[off + 2:off + 4] == b"\x08\x00" and len(d) >= off + 28:
        p.arp = (_H.unpack_from(d, off + 6)[0], mac_text(d[off + 8:off + 14]),
                 ip_text(d[off + 14:off + 18]), ip_text(d[off + 24:off + 28]))


def _ip(p: Pkt, d: bytes, off: int, depth: int) -> None:
    ver = d[off] >> 4
    if ver == 4:
        ihl = (d[off] & 15) * 4
        if ihl < 20 or len(d) < off + 20:
            return
        total = _H.unpack_from(d, off + 2)[0] or len(d) - off       # 0 = offloaded by the network card
        fr = _H.unpack_from(d, off + 6)[0]
        proto = d[off + 9]
        src, dst = ip_text(d[off + 12:off + 16]), ip_text(d[off + 16:off + 20])
        end = min(len(d), off + total)
        l4len = max(0, total - ihl)
        if fr & 0x3FFF:
            p.frag = (d[off + 4:off + 6], (fr & 0x1FFF) * 8, l4len, d[off + ihl:end])
            p.later_frag = bool(fr & 0x1FFF)
        off += ihl
    elif ver == 6:
        if len(d) < off + 40:
            return
        plen = _H.unpack_from(d, off + 4)[0] or len(d) - off - 40
        proto = d[off + 6]
        src, dst = ip_text(d[off + 8:off + 24]), ip_text(d[off + 24:off + 40])
        off += 40
        end = min(len(d), off + plen)
        l4len = plen
        for _ in range(10):
            if proto in (0, 43, 60, 135):
                n = (d[off + 1] + 1) * 8
            elif proto == 44:
                n = 8
                if _H.unpack_from(d, off + 2)[0] & 0xFFF8:
                    p.later_frag = True
            elif proto == 51:
                n = (d[off + 1] + 2) * 4
            else:
                break
            proto = d[off]
            off += n
            l4len -= n
            if p.later_frag:
                break
    else:
        return
    p.src, p.dst, p.proto = src, dst, proto
    if p.later_frag:
        return
    _l4(p, proto, d, off, end, l4len, depth)


def _l4(p: Pkt, proto: int, d: bytes, off: int, end: int, l4len: int, depth: int) -> None:
    if proto == TCP:
        sport, dport, seq, _, doff, flags = _TCPH.unpack_from(d, off)
        doff = (doff >> 4) * 4
        p.sport, p.dport, p.seq, p.flags = sport, dport, seq, flags
        if doff >= 20:
            p.payload = d[off + doff:end]
            p.plen = max(0, l4len - doff)
    elif proto == UDP:
        p.sport, p.dport = _HH.unpack_from(d, off)
        p.payload = d[off + 8:end]
        p.plen = max(0, l4len - 8)
        if p.dport == 4789 and depth < 4 and len(p.payload) > 22 and p.payload[0] & 8:
            _inner(p, "VXLAN", lambda q: _ether(q, d[:end], off + 16, depth + 1))
    elif proto in (ICMP, ICMP6):
        p.icmp = (d[off], d[off + 1])
        p.payload = d[off + 8:end]
        p.plen = max(0, l4len - 8)
    elif proto == 47 and depth < 4:
        fl, gp = _HH.unpack_from(d, off)
        o = off + 4 + (4 if fl & 0xC000 else 0) + (4 if fl & 0x2000 else 0) + (4 if fl & 0x1000 else 0)
        if fl & 7 == 1 and fl & 0x80:
            o += 4
        if gp in (0x0800, 0x86DD, 0x8100):
            _inner(p, "GRE", lambda q: _ethertype(q, gp, d[:end], o, depth + 1))
        elif gp == 0x6558:
            _inner(p, "GRE", lambda q: _ether(q, d[:end], o, depth + 1))
        elif gp == 0x880B:
            _inner(p, "PPTP", lambda q: _ppp(q, d[:end], o, depth + 1))
    elif proto in (4, 41) and depth < 4:
        _inner(p, "IP-in-IP", lambda q: _ip(q, d[:end], off, depth + 1))


def _ppp(q: Pkt, d: bytes, o: int, depth: int) -> None:
    if d[o:o + 2] == b"\xff\x03":
        o += 2
    if d[o] & 1:
        o += 1
    else:
        o += 2
    _ip(q, d, o, depth)


def _inner(p: Pkt, name: str, fn) -> None:
    """Look inside a tunnel. Keep the outer packet if the inside makes no sense."""
    q = Pkt(p.ts, p.wire)
    try:
        fn(q)
    except (struct.error, IndexError, ValueError):
        pass
    if q.src:
        for s in ("src", "dst", "proto", "sport", "dport", "flags", "seq", "payload", "plen", "icmp",
                  "later_frag"):
            setattr(p, s, getattr(q, s))
        p.tunnel = name


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
    "fc00::/7", "fe80::/10", "::1/128")]
_EXTRA_INTERNAL: List[Any] = []


@lru_cache(maxsize=65536)
def zone(ip: str) -> str:
    """internal, external, or group (multicast, broadcast, unspecified)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "group"
    if a.is_multicast or a.is_unspecified or ip == "255.255.255.255":
        return "group"
    for n in _EXTRA_INTERNAL + _INTERNAL:
        if a.version == n.version and a in n:
            return "internal"
    return "external"


def entropy(s) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def human(n: float) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return ("%d %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024
    return "%.1f TB" % n


def span(s: float) -> str:
    if s < 1:
        return "%d ms" % (s * 1000)
    if s < 120:
        return ("%.1f" % s).rstrip("0").rstrip(".") + " seconds"
    if s < 7200:
        return "%.0f minutes" % (s / 60)
    if s < 172800:
        return "%.1f hours" % (s / 3600)
    return "%.1f days" % (s / 86400)


def when(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "unknown"


def clean(b, limit: int = 200) -> str:
    s = b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b)
    return "".join(c if c.isprintable() else "\ufffd" for c in s[:limit])


def mask(v: str) -> str:
    return "\u2022" * 8 if v else "(empty)"


_TWO_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"}


def base_domain(name: str) -> str:
    p = name.rstrip(".").lower().split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in _TWO_LEVEL:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


# ---------------------------------------------------------------------------
# DNS and TLS parsing
# ---------------------------------------------------------------------------

QTYPE = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
         33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY", 252: "AXFR"}


def dns_name(d: bytes, i: int) -> Tuple[str, int]:
    out: List[str] = []
    end, hops, total = -1, 0, 0
    while True:
        n = d[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            if end < 0:
                end = i + 2
            i = (n & 0x3F) << 8 | d[i + 1]
            hops += 1
            if hops > 20:
                raise ValueError("pointer loop")
            continue
        if n & 0xC0:
            raise ValueError("bad label")
        out.append(clean(d[i + 1:i + 1 + n], 63))
        total += n + 1
        if total > 255:
            raise ValueError("name too long")
        i += 1 + n
    return ".".join(out), end if end >= 0 else i


def parse_dns(d: bytes) -> Optional[dict]:
    if len(d) < 12:
        return None
    _, fl, qd, an, _, _ = struct.unpack("!6H", d[:12])
    if qd != 1 or an > 200 or (fl >> 11) & 15:
        return None
    try:
        name, i = dns_name(d, 12)
        qt = _H.unpack_from(d, i)[0]
    except (IndexError, ValueError, struct.error):
        return None
    i += 4
    ans = []
    try:
        for _ in range(an):
            _, i = dns_name(d, i)
            t, _, _, ln = struct.unpack_from("!HHIH", d, i)
            i += 10
            if (t == 1 and ln == 4) or (t == 28 and ln == 16):
                ans.append(ip_text(d[i:i + ln]))
            elif t == 5:
                ans.append(dns_name(d, i)[0])
            i += ln
    except (IndexError, ValueError, struct.error):
        pass
    return {"name": name, "type": QTYPE.get(qt, "TYPE%d" % qt), "resp": bool(fl & 0x8000),
            "rcode": fl & 15, "answers": ans}


TLS_NAME = {0x0002: "SSL 2.0", 0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
            0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
PQ_GROUPS = {4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
             512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024", 25497: "X25519Kyber768Draft00"}


def _grease(v: int) -> bool:
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


class NeedMore(Exception):
    pass


def tls_message(buf: bytes) -> Tuple[int, bytes]:
    """First handshake message in a stream, joined across TLS records."""
    out, i = bytearray(), 0
    while True:
        if i + 5 > len(buf):
            raise NeedMore
        if buf[i] != 0x16 or buf[i + 1] != 3:
            raise ValueError("not a handshake")
        n = _H.unpack_from(buf, i + 3)[0]
        out += buf[i + 5:i + 5 + n]
        if len(out) >= 4:
            need = 4 + int.from_bytes(out[1:4], "big")
            if need > 65536:
                raise ValueError("too large")
            if len(out) >= need:
                return out[0], bytes(out[4:need])
        if i + 5 + n > len(buf):
            raise NeedMore
        i += 5 + n


def _exts(d: bytes, i: int) -> List[Tuple[int, bytes]]:
    out = []
    if i + 2 > len(d):
        return out
    end = min(len(d), i + 2 + _H.unpack_from(d, i)[0])
    i += 2
    while i + 4 <= end:
        t, n = _HH.unpack_from(d, i)
        out.append((t, d[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def _u16s(b: bytes) -> List[int]:
    return [_H.unpack_from(b, i)[0] for i in range(0, len(b) - 1, 2)]


def parse_client_hello(d: bytes) -> dict:
    ver = _H.unpack_from(d, 0)[0]
    i = 34
    i += 1 + d[i]
    n = _H.unpack_from(d, i)[0]
    ciphers = [c for c in _u16s(d[i + 2:i + 2 + n]) if not _grease(c)]
    i += 2 + n
    i += 1 + d[i]
    ext = [(t, b) for t, b in _exts(d, i) if not _grease(t)]
    em = dict(ext)
    sni, alpn = "", ""
    b = em.get(0, b"")
    if len(b) > 5 and b[2] == 0:
        sni = clean(b[5:5 + _H.unpack_from(b, 3)[0]], 255).lower()
    b = em.get(16, b"")
    if len(b) > 3:
        alpn = clean(b[3:3 + b[2]], 50)
    groups = [g for g in _u16s(em.get(10, b"")[2:]) if not _grease(g)]
    points = list(em.get(11, b"")[1:])
    sigs = [s for s in _u16s(em.get(13, b"")[2:]) if not _grease(s)]
    vers = [v for v in _u16s(em.get(43, b"")[1:]) if not _grease(v)]
    top = max(vers) if vers else ver
    ja3s = ",".join([str(ver)] + ["-".join(map(str, x)) for x in (ciphers, [t for t, _ in ext], groups, points)])

    def h12(s: str) -> str:
        return hashlib.sha256(s.encode()).hexdigest()[:12] if s else "0" * 12
    a = alpn
    a2 = "00" if not a else (a[0] + a[-1] if a[0].isalnum() and a[-1].isalnum() and a.isascii()
                             else "%x%x" % (ord(a[0]) >> 4 & 15, ord(a[-1]) & 15))
    vn = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 2: "s2"}.get(top, "00")
    es = ",".join(sorted("%04x" % t for t, _ in ext if t not in (0, 16)))
    if sigs and es:
        es += "_" + ",".join("%04x" % s for s in sigs)
    ja4 = "t%s%s%02d%02d%s_%s_%s" % (vn, "d" if 0 in em else "i", min(99, len(ciphers)), min(99, len(ext)),
                                     a2, h12(",".join(sorted("%04x" % c for c in ciphers))), h12(es))
    return {"version": top, "sni": sni, "alpn": alpn, "ja3": hashlib.md5(ja3s.encode()).hexdigest(),
            "ja4": ja4, "pq": any(g in PQ_GROUPS for g in groups)}


def parse_server_hello(d: bytes) -> dict:
    ver = _H.unpack_from(d, 0)[0]
    i = 34
    i += 1 + d[i]
    cipher = _H.unpack_from(d, i)[0]
    em = dict(_exts(d, i + 3))
    if len(em.get(43, b"")) == 2:
        ver = _H.unpack(em[43])[0]
    grp = _H.unpack_from(em[51])[0] if len(em.get(51, b"")) >= 2 else 0
    return {"version": ver, "cipher": cipher, "pq": PQ_GROUPS.get(grp, "")}


# ---------------------------------------------------------------------------
# What each finding means
# ---------------------------------------------------------------------------

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# category: (MITRE id, MITRE name, why it matters, what to do)
KB: Dict[str, Tuple[str, str, str, str]] = {
    "ioc": ("", "", "This matches an entry on the watch list you supplied.",
            "Isolate the internal computer and start your incident process."),
    "beacon": ("T1071", "Application Layer Protocol",
               "Malware often checks in with its controller on a fixed timer. Ordinary software such as updaters, "
               "monitoring agents and chat apps does this too, so the timer alone is not proof.",
               "Look up the destination. On the computer, find which program owns the connection. If nobody "
               "recognizes it, isolate the computer."),
    "dns_tunnel": ("T1071.004", "Application Layer Protocol: DNS",
                   "Long, random-looking names under one domain are how data is smuggled out through DNS, which most "
                   "firewalls allow. Some security and content-delivery products also do this.",
                   "Check who owns the domain. If it is not a product you use, block it and examine the computer."),
    "dga": ("T1568.002", "Domain Generation Algorithms",
            "One computer asked for many different domains that do not exist. Malware does this while hunting for a "
            "live controller.", "Scan the computer for malware and review the list of names."),
    "scan": ("T1046", "Network Service Discovery",
             "Something is mapping which services are open. It may be an approved vulnerability scanner or an "
             "intruder looking around.",
             "Confirm whether this address is an approved scanner. If it is not, find out what is running there."),
    "syn_flood": ("T1498.001", "Direct Network Flood",
                  "Many half-open connections can knock a service offline.",
                  "Check whether the service was slow or down at this time. Turn on SYN cookies or upstream filtering."),
    "arp": ("T1557.002", "ARP Cache Poisoning",
            "Two devices claimed the same IP address. An attacker does this to sit between two computers and read "
            "their traffic. Failover pairs and address conflicts look the same.",
            "Look up both hardware addresses on the switch. If one is unknown, disconnect it."),
    "llmnr": ("T1557.001", "LLMNR/NBT-NS Poisoning",
              "One computer answered for many different names. Tools such as Responder do this to trick others into "
              "sending it their password hashes.",
              "Find this computer now. Then turn off LLMNR and NetBIOS name resolution by Group Policy."),
    "exfil": ("T1048", "Exfiltration Over Alternative Protocol",
              "Far more data left than came back. Backups and cloud sync look like this, and so does theft.",
              "Confirm the destination is a service you use and the amount is expected."),
    "creds": ("T1040", "Network Sniffing",
              "The password crossed the network unencrypted. Anyone on the path could have read it.",
              "Change this password now, anywhere it is used. Then move the service to an encrypted version."),
    "ldap": ("T1040", "Network Sniffing",
             "A directory password crossed the network unencrypted. Service accounts are often used this way.",
             "Change the password. Point the application at LDAPS (636) and require LDAP signing."),
    "telnet": ("T1040", "Network Sniffing", "Everything typed in a Telnet session, passwords included, is readable.",
               "Replace Telnet with SSH and change any password used in this session."),
    "snmp": ("T1040", "Network Sniffing",
             "SNMP v1 and v2c send their community string, which works as a password, in the clear.",
             "Move to SNMPv3, or restrict SNMP to the management network."),
    "ntlm_out": ("T1187", "Forced Authentication",
                 "A Windows login hash was sent to an outside address. Attackers set traps, such as a link or document, "
                 "to collect these and crack or reuse them.",
                 "Reset this user's password. Block outbound SMB (445), and find what triggered the login."),
    "ntlm1": ("T1557", "Adversary-in-the-Middle",
              "NTLMv1 is an old login method that is quickly broken once captured.",
              "Set LAN Manager authentication level to send NTLMv2 only and refuse LM and NTLM."),
    "smb1": ("T1210", "Exploitation of Remote Services",
             "SMBv1 is the file-sharing version abused by WannaCry. Microsoft no longer installs it by default.",
             "Turn off SMBv1 on both ends. Old printers and storage boxes are the usual reason it is still on."),
    "brute": ("T1110", "Brute Force", "Repeated connections to a login service suggest password guessing.",
              "Check the login logs for failures followed by a success. Block the source and require MFA."),
    "lateral": ("T1021", "Remote Services",
                "One computer reached many others over remote-admin services. Admin tools do this, and so does an "
                "intruder spreading.", "Confirm this is an admin or management server. If not, isolate it."),
    "exe": ("T1105", "Ingress Tool Transfer",
            "A program was downloaded without encryption, so it could be seen and altered on the way.",
            "Find the file on the computer, scan it, and check where it came from."),
    "script_ua": ("T1059", "Command and Scripting Interpreter",
                  "The request came from a scripting tool, not a browser. Admin scripts do this. So do many "
                  "first-stage attacks.", "Check what ran this command on the computer and when."),
    "icmp_tunnel": ("T1095", "Non-Application Layer Protocol",
                    "Ping packets normally repeat the same filler. These carried changing data, which is how ping is "
                    "used to hide a connection.", "Examine the internal computer and block ping to outside addresses."),
    "port": ("T1571", "Non-Standard Port",
             "This port is a common default for remote-control tools. Ordinary software occasionally uses it as well.",
             "Find which program owns the connection on the computer."),
    "ja3": ("T1071.001", "Web Protocols",
            "The way this connection was set up matches a published fingerprint. Different programs can share a "
            "fingerprint, so treat it as a lead.", "Check the destination and the program that made the connection."),
    "old_tls": ("T1557", "Adversary-in-the-Middle",
                "The server agreed to an outdated version of encryption that no longer meets common standards.",
                "Turn off everything below TLS 1.2 on the server."),
    "frag": ("T1562", "Impair Defenses",
             "Packet pieces overlapped with different contents, a trick for slipping past security tools.",
             "Examine the sender. Normal networks do not do this."),
}

# Published by the JA3 project (github.com/salesforce/ja3). Use --watchlist to add your own.
JA3_KNOWN = {
    "e7d705a3286e19ea42f587b344ee6865": "Tor client",
    "6734f37431670b3ab4292b8f60f29984": "Trickbot",
    "4d7a28d6f2263ed61de88ca66eb011e3": "Emotet",
}
C2_PORTS = {1337, 4444, 6666, 6667, 12345, 27374, 31337}
ADMIN_PORTS = {22: "SSH", 135: "RPC", 445: "SMB", 3389: "Remote Desktop", 5985: "WinRM", 5986: "WinRM"}
LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 3306: "MySQL",
               3389: "Remote Desktop", 5900: "VNC"}
SERVICE = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
           69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS",
           139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP trap", 389: "LDAP", 443: "HTTPS", 445: "SMB",
           500: "IPsec", 514: "Syslog", 587: "SMTP", 636: "LDAPS", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S",
           1433: "SQL Server", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "Remote Desktop", 4500: "IPsec",
           5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM",
           6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 9200: "Elasticsearch", 27017: "MongoDB"}
# Products known to send long machine-made DNS names. Lowers severity, never hides.
DNS_KNOWN = {"akadns.net", "akamaiedge.net", "amazonaws.com", "cloudfront.net", "mcafee.com", "avqs.mcafee.com",
             "sophosxl.net", "spotify.com", "trendmicro.com", "windowsupdate.com", "azure.com", "windows.net",
             "office.com", "barracudabrts.com", "e5.sk", "mailshell.net", "googlevideo.com", "ui.com"}


class Finding:
    def __init__(self, cat: str, sev: str, title: str, seen: str, src: str = "", dst: str = "",
                 filt: str = "", first: float = 0.0, last: float = 0.0, samples: Optional[List[str]] = None,
                 indicators: Optional[List[Tuple[str, str]]] = None):
        self.cat, self.sev, self.title, self.seen = cat, sev, title, seen
        self.src, self.dst, self.filter = src, dst, filt
        self.first, self.last = first, last or first
        self.samples = samples or []
        self.indicators = indicators or []

    def to_dict(self) -> dict:
        k = KB[self.cat]
        return {"category": self.cat, "severity": self.sev, "title": self.title, "seen": self.seen,
                "why": k[2], "do": k[3], "mitre_id": k[0], "mitre_name": k[1], "source": self.src,
                "destination": self.dst, "wireshark_filter": self.filter, "first_seen": when(self.first),
                "last_seen": when(self.last), "samples": self.samples,
                "indicators": [{"type": t, "value": v} for t, v in self.indicators]}


class Flow:
    __slots__ = ("client", "server", "cport", "port", "proto", "pkts", "c_bytes", "s_bytes", "c_data", "s_data",
                 "first", "last", "syn", "synack", "est", "name", "app", "post", "resp", "user", "c_head",
                 "s_head", "tls")

    def __init__(self, client, server, cport, port, proto, ts):
        self.client, self.server, self.cport, self.port, self.proto = client, server, cport, port, proto
        self.pkts = self.c_bytes = self.s_bytes = self.c_data = self.s_data = 0
        self.first = self.last = ts
        self.syn = self.synack = self.est = self.post = self.resp = False
        self.name = self.app = self.user = ""
        self.c_head = self.s_head = None
        self.tls = None


class Head:
    """In-order start of one side of a TCP stream, just enough to read a TLS greeting."""
    __slots__ = ("base", "buf", "segs", "done")

    def __init__(self, base: int):
        self.base, self.buf, self.segs, self.done = base, bytearray(), {}, False

    def add(self, seq: int, data: bytes) -> bytes:
        rel = (seq - self.base) & 0xFFFFFFFF
        if rel < 65536 and len(self.segs) < 64:
            self.segs.setdefault(rel, data)
        moved = True
        while moved:
            moved = False
            for o in sorted(self.segs):
                if o <= len(self.buf):
                    s = self.segs.pop(o)
                    if o + len(s) > len(self.buf):
                        self.buf += s[len(self.buf) - o:]
                        moved = True
                    break
        return bytes(self.buf)


METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"CONN", b"PROP")
RE_HOST = re.compile(rb"\r\nHost:[ \t]*([^\r\n]{1,255})", re.I)
RE_UA = re.compile(rb"\r\nUser-Agent:[ \t]*([^\r\n]{1,300})", re.I)
RE_BASIC = re.compile(rb"\r\n(?:Proxy-)?Authorization:[ \t]*Basic[ \t]+([A-Za-z0-9+/=]{4,1000})", re.I)
RE_PASSF = re.compile(rb"(?:^|[&?\s])([\w.\-]{0,40}(?:passw(?:or)?d|passwd|pwd|passphrase|user_?pass|^pass|[&?]pass)"
                      rb"[\w.\-]{0,20})=([^&\s]{1,200})", re.I)
RE_USERF = re.compile(rb"(?:^|[&?\s])(?:[\w.\-]{0,30}(?:user|login|email|uname|userid)[\w.\-]{0,20})=([^&\s]{1,200})", re.I)
RE_SCRIPT = re.compile(r"powershell|certutil|bitsadmin|wscript|cscript|mshta|winhttprequest", re.I)
RE_EXE = re.compile(rb"^(?:[0-9a-fA-F]{1,8}\r\n)?(MZ|\x7fELF)")


class Analyzer:
    """Feed packets in, then call finish() for the results."""

    MAX_FLOWS = 1_000_000

    def __init__(self, show_secrets: bool = False, watchlist: Optional[Dict[str, str]] = None,
                 exfil_mb: float = 10.0):
        self.show = show_secrets
        self.watch = watchlist or {}
        self.exfil_bytes = exfil_mb * 1048576
        self.packets = self.bytes = self.undecoded = 0
        self.first = self.last = None                      # type: Optional[float]
        self.links: Counter = Counter()
        self.protos: Counter = Counter()
        self.flows: Dict[tuple, Flow] = {}
        self.hosts: Dict[str, list] = {}
        self.names: Dict[str, str] = {}
        self.dns_q: Counter = Counter()
        self.dns_by: Dict[tuple, dict] = {}
        self.nx: Dict[str, set] = defaultdict(set)
        self.dns_ok: Counter = Counter()
        self.arp: Dict[str, dict] = defaultdict(dict)
        self.llmnr: Dict[str, dict] = defaultdict(dict)
        self.events: Dict[tuple, list] = {}
        self.pings: Dict[tuple, list] = {}
        self.unreach: Dict[tuple, set] = defaultdict(set)
        self.frags: Dict[tuple, dict] = {}
        self.fragbad: Dict[tuple, float] = {}
        self.tls: List[dict] = []
        self.http: List[dict] = []
        self.hits: Dict[tuple, Finding] = {}
        self.snmp: Dict[tuple, list] = {}
        self.telnet: Dict[tuple, Flow] = {}
        self.warnings: List[str] = []
        self._tl: Dict[int, int] = defaultdict(int)
        self._tw = 1.0
        self.tunnels: Counter = Counter()

    # -- intake ------------------------------------------------------------

    def feed(self, ts: float, link: int, data: bytes, wire: int) -> None:
        self.links[link] += 1
        p = decode(ts, link, data, wire)
        self.packets += 1
        self.bytes += wire
        if self.first is None or ts < self.first:
            self.first = ts
        if self.last is None or ts > self.last:
            self.last = ts
        self._timeline(ts, wire)
        if p.arp:
            self.protos["ARP"] += 1
            self._arp(p)
            return
        if not p.src:
            self.undecoded += 1
            self.protos["Other"] += 1
            return
        if p.tunnel:
            self.tunnels[p.tunnel] += 1
        self._host(p)
        if p.frag:
            self._frag(p)
        if p.later_frag:
            self.protos["IP fragment"] += 1
            return
        if p.proto in (TCP, UDP):
            f, from_client = self._flow(p)
            if f is not None:
                if p.proto == TCP:
                    self._tcp(p, f, from_client)
                else:
                    self._udp(p, f, from_client)
                self.protos[f.app or SERVICE.get(f.port) or PROTO[p.proto]] += 1
        else:
            self.protos[PROTO.get(p.proto, "IP protocol %d" % p.proto)] += 1
            if p.icmp:
                self._icmp(p)

    def _timeline(self, ts: float, wire: int) -> None:
        base = self.first or 0.0
        if not hasattr(self, "_t0"):
            self._t0 = base
        k = int((ts - self._t0) / self._tw)
        self._tl[k] += wire
        while len(self._tl) > 1200:
            self._tw *= 2
            new: Dict[int, int] = defaultdict(int)
            for a, v in self._tl.items():
                new[a // 2] += v
            self._tl = new

    def _host(self, p: Pkt) -> None:
        h = self.hosts.get(p.src)
        if h is None:
            h = self.hosts[p.src] = [0, 0, 0, 0]
        h[0] += p.wire
        h[2] += 1
        h = self.hosts.get(p.dst)
        if h is None:
            h = self.hosts[p.dst] = [0, 0, 0, 0]
        h[1] += p.wire
        h[3] += 1

    def _flow(self, p: Pkt) -> Tuple[Optional[Flow], bool]:
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (a, b, p.proto) if a <= b else (b, a, p.proto)
        f = self.flows.get(key)
        fresh_syn = p.proto == TCP and p.flags & (SYN | ACK) == SYN
        if f is None or (fresh_syn and f.est and p.ts - f.last > 1):
            if f is not None:
                key = key + (len(self.flows),)
                old = self.flows.pop(key[:3])
                self.flows[key] = old
                key = key[:3]
            if len(self.flows) >= self.MAX_FLOWS:
                if not self.warnings:
                    self.warnings.append("This capture has over a million connections. Only the first million "
                                         "were tracked in detail.")
                return None, True
            client_is_src = self._client_is_src(p)
            if client_is_src:
                f = Flow(p.src, p.dst, p.sport, p.dport, p.proto, p.ts)
            else:
                f = Flow(p.dst, p.src, p.dport, p.sport, p.proto, p.ts)
            self.flows[key] = f
        from_client = p.src == f.client and p.sport == f.cport
        f.pkts += 1
        f.last = max(f.last, p.ts)
        if from_client:
            f.c_bytes += p.wire
            f.c_data += p.plen
        else:
            f.s_bytes += p.wire
            f.s_data += p.plen
        return f, from_client

    @staticmethod
    def _client_is_src(p: Pkt) -> bool:
        if p.proto == TCP and p.flags & SYN:
            return not p.flags & ACK
        s_known, d_known = p.sport in SERVICE, p.dport in SERVICE
        if s_known != d_known:
            return d_known
        return p.sport >= p.dport

    def _hit(self, cat: str, key: tuple, sev: str, title: str, seen: str, src: str, dst: str, filt: str, ts: float,
             sample: str = "", ind: Optional[List[Tuple[str, str]]] = None) -> None:
        k = (cat,) + key
        f = self.hits.get(k)
        if f is None:
            if sum(1 for x in self.hits if x[0] == cat) >= 200:
                return
            self.hits[k] = f = Finding(cat, sev, title, seen, src, dst, filt, ts, ts, [], ind)
        f.last = max(f.last, ts)
        if sample and sample not in f.samples and len(f.samples) < 8:
            f.samples.append(sample)

    def _secret(self, v: str) -> str:
        return v if self.show else mask(v)

    # -- TCP ---------------------------------------------------------------

    def _tcp(self, p: Pkt, f: Flow, c: bool) -> None:
        fl = p.flags
        if fl & SYN:
            if fl & ACK:
                f.synack = True
                f.s_head = Head((p.seq + 1) & 0xFFFFFFFF)
            else:
                f.syn = True
                f.c_head = Head((p.seq + 1) & 0xFFFFFFFF)
                self._event(f, p.ts)
        elif c and f.synack and fl & ACK and not fl & RST:
            f.est = True
        d = p.payload
        if not d or (p.plen <= 1):
            return
        if not f.synack:
            f.est = True
        if c:
            self._event(f, p.ts)
        self._tls(p, f, c, d)
        if f.app == "TLS":
            return
        port = f.port
        if c:
            if d[:4] in METHODS:
                self._http_req(p, f, d)
            elif f.post:
                self._form(p, f, d, f.name)
            if port == 21 or port == 110:
                self._ftp_pop(p, f, d)
            elif port in (25, 587, 2525):
                self._smtp(p, f, d)
            elif port == 143:
                self._imap(p, f, d)
            elif port in (389, 3268):
                self._ldap(p, f, d)
            elif port == 23:
                f.app = "Telnet"
                self.telnet.setdefault((f.client, f.server), f)
        else:
            if d[:5] == b"HTTP/":
                f.app = "HTTP"
                i = d.find(b"\r\n\r\n")
                body = d[i + 4:] if i >= 0 else b""
                f.resp = i >= 0 and not body
                if body:
                    self._exe(p, f, body)
            elif f.resp:
                f.resp = False
                self._exe(p, f, d)
        if port in (139, 445) and d[4:8] == b"\xffSMB" and not c:
            self._hit("smb1", (f.client, f.server), "MEDIUM", "Outdated SMBv1 file sharing in use",
                      "%s and %s completed an SMBv1 exchange." % (f.client, f.server), f.client, f.server,
                      flt(f.client, f.server) + " && smb", p.ts)
        if c:
            i = d.find(b"NTLMSSP\x00\x03\x00\x00\x00")
            if i >= 0:
                self._ntlm(p, f, d[i:])
            elif f.app == "HTTP" or d[:4] in METHODS:
                i = d.find(b"TlRMTVNTUAAD")
                if i >= 0:
                    raw = re.match(rb"[A-Za-z0-9+/=]+", d[i:]).group(0)
                    try:
                        self._ntlm(p, f, base64.b64decode(raw[:len(raw) // 4 * 4]))
                    except (binascii.Error, ValueError):
                        pass

    def _event(self, f: Flow, ts: float) -> None:
        """Note the moments a client starts talking, for the timing check."""
        if zone(f.server) != "external" or f.port in (53, 123):
            return
        k = (f.client, f.server, f.port, f.proto)
        e = self.events.get(k)
        if e is None:
            self.events[k] = [ts, [ts]]
        else:
            if ts - e[0] > 1.0 and len(e[1]) < 20000:
                e[1].append(ts)
            if ts > e[0]:
                e[0] = ts

    def _tls(self, p: Pkt, f: Flow, c: bool, d: bytes) -> None:
        h = f.c_head if c else f.s_head
        if h is None:
            if d[0] != 0x16:
                return
            h = Head(p.seq)
            if c:
                f.c_head = h
            else:
                f.s_head = h
        if h.done:
            return
        buf = h.add(p.seq, d)
        if not buf:
            return
        if buf[0] != 0x16 or (len(buf) > 1 and buf[1] != 3):
            h.done, h.segs, h.buf = True, {}, bytearray()
            return
        f.app = "TLS"
        try:
            kind, body = tls_message(buf)
            if c and kind == 1:
                t = parse_client_hello(body)
                t.update(client=f.client, server=f.server, port=f.port, ts=p.ts, negotiated=0, cipher=0, pq_used="")
                f.tls, f.name = t, t["sni"]
                if t["sni"]:
                    self.names.setdefault(f.server, t["sni"])
                if len(self.tls) < 200000:
                    self.tls.append(t)
            elif not c and kind == 2:
                s = parse_server_hello(body)
                if f.tls is None:
                    f.tls = {"client": f.client, "server": f.server, "port": f.port, "ts": p.ts, "sni": "", "alpn": "",
                             "ja3": "", "ja4": "", "pq": False, "version": 0}
                    self.tls.append(f.tls)
                f.tls.update(negotiated=s["version"], cipher=s["cipher"], pq_used=s["pq"])
        except NeedMore:
            if len(buf) < 65000:
                return
        except (ValueError, IndexError, struct.error):
            pass
        h.done, h.segs, h.buf = True, {}, bytearray()

    def _http_req(self, p: Pkt, f: Flow, d: bytes) -> None:
        line = d.split(b"\r\n", 1)[0].split(b" ")
        if len(line) < 3 or not line[-1].startswith(b"HTTP/"):
            return
        f.app = "HTTP"
        i = d.find(b"\r\n\r\n")
        head = d[:i + 2] if i >= 0 else d
        m = RE_HOST.search(head)
        host = clean(m.group(1)).strip().lower() if m else f.server
        m = RE_UA.search(head)
        ua = clean(m.group(1), 300) if m else ""
        uri = clean(b" ".join(line[1:-1]), 500)
        f.name = host
        f.post = line[0] in (b"POST", b"PUT")
        self.names.setdefault(f.server, host.split(":")[0])
        if len(self.http) < 100000:
            shown = uri if self.show else re.sub(r"(?i)((?:pass|pwd|token|key|secret)[\w\-]*=)[^&]+", r"\1[hidden]", uri)
            self.http.append({"ts": p.ts, "client": f.client, "server": f.server, "method": clean(line[0], 10),
                              "host": host, "uri": shown, "agent": ua})
        if ua and RE_SCRIPT.search(ua):
            self._hit("script_ua", (f.client, host), "MEDIUM" if zone(f.server) == "external" else "LOW",
                      "Scripting tool downloaded from the web",
                      "%s fetched from %s using \u201c%s\u201d." % (f.client, host, ua[:80]), f.client, f.server,
                      flt(f.client, f.server) + " && http", p.ts, uri[:120], [("domain", host)])
        m = RE_BASIC.search(head)
        if m:
            try:
                u, _, pw = base64.b64decode(m.group(1) + b"=" * (-len(m.group(1)) % 4)).decode("utf-8", "replace").partition(":")
                self._cred(p, f, "web page login (HTTP Basic)", u, pw, host)
            except (binascii.Error, ValueError):
                pass
        if f.post and i >= 0:
            self._form(p, f, d[i + 4:], host)
        q = line[1].find(b"?") if len(line) > 1 else -1
        if q >= 0:
            self._form(p, f, line[1][q:], host)

    def _form(self, p: Pkt, f: Flow, body: bytes, host: str) -> None:
        if not body or len(body) > 65536:
            return
        m = RE_PASSF.search(body[:8192])
        if m:
            u = RE_USERF.search(body[:8192])
            from urllib.parse import unquote_plus
            self._cred(p, f, "web form login", unquote_plus(clean(u.group(1))) if u else "",
                       unquote_plus(clean(m.group(2))), host)

    def _cred(self, p: Pkt, f: Flow, kind: str, user: str, pw: str, where: str = "") -> None:
        if not pw:
            return
        user = clean(user, 80)
        ext = zone(f.server) == "external"
        name = where or self.names.get(f.server) or f.server
        self._hit("creds", (f.client, f.server, kind, user), "CRITICAL" if ext else "HIGH",
                  "Password sent without encryption",
                  "%s logged in to %s%s. Method: %s." % (f.client, name, " as \u201c%s\u201d" % user if user else "", kind),
                  f.client, f.server, flt(f.client, f.server) + " && tcp.port == %d" % f.port, p.ts,
                  "user %s, password %s" % (user or "?", self._secret(clean(pw, 80))))

    def _ftp_pop(self, p: Pkt, f: Flow, d: bytes) -> None:
        f.app = "FTP" if f.port == 21 else "POP3"
        for ln in d[:2048].split(b"\n"):
            ln = ln.strip(b"\r ")
            if ln[:5].upper() == b"USER ":
                f.user = clean(ln[5:], 80)
            elif ln[:5].upper() == b"PASS ":
                if f.user.lower() not in ("anonymous", "ftp"):
                    self._cred(p, f, f.app, f.user, clean(ln[5:], 80))

    def _smtp(self, p: Pkt, f: Flow, d: bytes) -> None:
        f.app = "SMTP"
        m = re.match(rb"AUTH PLAIN ([A-Za-z0-9+/=]{4,})", d, re.I)
        if m:
            try:
                parts = base64.b64decode(m.group(1)).split(b"\x00")
                if len(parts) >= 3:
                    self._cred(p, f, "email sending (SMTP)", clean(parts[1]), clean(parts[2]))
            except (binascii.Error, ValueError):
                pass
        elif re.match(rb"AUTH LOGIN", d, re.I):
            f.user = "\x01"
            m = re.match(rb"AUTH LOGIN ([A-Za-z0-9+/=]{2,})", d, re.I)
            if m:
                f.user = "\x02" + self._b64(m.group(1))
        elif f.user == "\x01":
            f.user = "\x02" + self._b64(d.strip())
        elif f.user.startswith("\x02"):
            u, f.user = f.user[1:], ""
            self._cred(p, f, "email sending (SMTP)", u, self._b64(d.strip()))

    @staticmethod
    def _b64(b: bytes) -> str:
        try:
            return clean(base64.b64decode(b), 80)
        except (binascii.Error, ValueError):
            return ""

    def _imap(self, p: Pkt, f: Flow, d: bytes) -> None:
        f.app = "IMAP"
        m = re.match(rb'\S{1,20} LOGIN "?([^"\s]+)"? "?([^"\r\n]+)"?', d, re.I)
        if m:
            self._cred(p, f, "email reading (IMAP)", clean(m.group(1)), clean(m.group(2)))

    def _ldap(self, p: Pkt, f: Flow, d: bytes) -> None:
        try:
            i = _ber(d, 0, 0x30)[0]
            a, n = _ber(d, i, 0x02)
            i, _ = _ber(d, a + n, 0x60)
            a, n = _ber(d, i, 0x02)
            a, n = _ber(d, a + n, 0x04)
            user = clean(d[a:a + n], 120)
            a, n = _ber(d, a + n, 0x80)
            pw = clean(d[a:a + n], 80)
        except (ValueError, IndexError):
            return
        f.app = "LDAP"
        if pw:
            self._hit("ldap", (f.client, f.server, user), "HIGH", "Directory password sent without encryption",
                      "%s signed in to the directory server %s as \u201c%s\u201d." % (f.client, f.server, user), f.client,
                      f.server, flt(f.client, f.server) + " && ldap", p.ts, "password " + self._secret(pw))

    def _ntlm(self, p: Pkt, f: Flow, d: bytes) -> None:
        if len(d) < 52:
            return

        def field(o: int) -> bytes:
            n, _, off = struct.unpack_from("<HHI", d, o)
            return d[off:off + n]
        nt_len = _H.unpack(d[20:22][::-1])[0]
        uni = len(d) >= 64 and struct.unpack_from("<I", d, 60)[0] & 1
        enc = "utf-16-le" if uni or len(d) < 64 else "latin-1"
        dom, user = (clean(field(o).decode(enc, "replace"), 60) for o in (28, 36))
        if not user or not nt_len:
            return
        who = (dom + "\\" if dom else "") + user
        if zone(f.server) == "external" and zone(f.client) == "internal":
            self._hit("ntlm_out", (f.client, f.server, who), "CRITICAL", "Windows login hash sent outside the network",
                      "%s sent the login for %s to %s over %s." % (f.client, who, f.server, SERVICE.get(f.port, "port %d" % f.port)),
                      f.client, f.server, flt(f.client, f.server) + " && ntlmssp", p.ts, "", [("ip", f.server)])
        if nt_len == 24:
            self._hit("ntlm1", (f.client, f.server, who), "HIGH", "Weak Windows login (NTLMv1)",
                      "%s logged in to %s as %s using NTLMv1." % (f.client, f.server, who), f.client, f.server,
                      flt(f.client, f.server) + " && ntlmssp", p.ts)

    def _exe(self, p: Pkt, f: Flow, body: bytes) -> None:
        m = RE_EXE.match(body)
        if not m or (m.group(1) == b"MZ" and len(body) > 300 and b"PE\x00\x00" not in body and b"This program" not in body):
            return
        kind = "Windows" if m.group(1) == b"MZ" else "Linux"
        uri = next((h["uri"] for h in reversed(self.http) if h["client"] == f.client and h["server"] == f.server), "")
        self._hit("exe", (f.client, f.server), "HIGH" if zone(f.server) == "external" else "MEDIUM",
                  "%s program downloaded without encryption" % kind,
                  "%s downloaded a program from %s." % (f.client, f.name or f.server), f.client, f.server,
                  flt(f.client, f.server) + " && http", p.ts, (f.name or f.server) + uri[:150],
                  [("domain" if f.name and f.name != f.server else "ip", f.name or f.server)])

    # -- UDP, ICMP, ARP, fragments ------------------------------------------

    def _udp(self, p: Pkt, f: Flow, c: bool) -> None:
        d, port = p.payload, f.port
        if c and port not in (53, 123) and d:
            self._event(f, p.ts)
        if port in (53, 5353, 5355):
            q = parse_dns(d)
            if q:
                f.app = SERVICE[port]
                if port == 53:
                    self._dns(p, f, c, q)
                elif port == 5355 and q["resp"] and q["answers"]:
                    self.llmnr[p.src].setdefault(q["name"].lower(), p.ts)
        elif port == 161 and c and d[:1] == b"\x30":
            try:
                i = _ber(d, 0, 0x30)[0]
                a, n = _ber(d, i, 0x02)
                ver = d[a]
                a, n = _ber(d, a + n, 0x04)
                if ver in (0, 1) and n:
                    f.app = "SNMP"
                    self.snmp.setdefault((f.client, clean(d[a:a + n], 60)), [p.ts, set()])[1].add(f.server)
            except (ValueError, IndexError):
                pass
        elif port == 443 and d and d[0] & 0xC0 == 0xC0:
            f.app = "QUIC"

    def _dns(self, p: Pkt, f: Flow, c: bool, q: dict) -> None:
        name = q["name"].lower()
        if q["resp"]:
            if q["rcode"] == 3 and name.count(".") >= 1 and not name.endswith((".arpa", ".local", ".lan", ".internal")):
                if len(self.nx[f.client]) < 5000:
                    self.nx[f.client].add(base_domain(name))
            elif q["rcode"] == 0 and q["answers"]:
                self.dns_ok[f.client] += 1
                for a in q["answers"]:
                    if a and a[-1] in "0123456789abcdef:" and len(self.names) < 200000 and _is_ip(a):
                        self.names[a] = name
            return
        self.dns_q[(name, q["type"])] += 1
        if name.endswith(".arpa"):
            return
        b = base_domain(name)
        sub = name[:-len(b) - 1] if len(name) > len(b) else ""
        if len(sub) < 20:
            return
        flat = sub.replace(".", "")
        if len(sub) >= 50 or entropy(flat) > 3.8:
            s = self.dns_by.get((f.client, b))
            if s is None:
                s = self.dns_by[(f.client, b)] = {"subs": set(), "n": 0, "bytes": 0, "types": Counter(), "first": p.ts,
                                                  "last": p.ts, "dst": f.server, "sample": []}
            s["n"] += 1
            s["bytes"] += len(flat)
            s["types"][q["type"]] += 1
            s["last"] = p.ts
            if len(s["subs"]) < 20000:
                s["subs"].add(sub)
            if len(s["sample"]) < 3:
                s["sample"].append(name)

    def _icmp(self, p: Pkt) -> None:
        t = p.icmp[0]
        if p.proto == ICMP and t == 3 and p.icmp[1] == 3 and len(p.payload) >= 28 and p.payload[9] == UDP:
            d = p.payload
            self.unreach[(ip_text(d[12:16]), ip_text(d[16:20]))].add(_H.unpack_from(d, (d[0] & 15) * 4 + 2)[0])
        if t in ((8, 0) if p.proto == ICMP else (128, 129)) and p.plen >= 40:
            k = tuple(sorted((p.src, p.dst)))
            e = self.pings.setdefault(k, [p.ts, p.ts, set(), 0, 0, p.src])
            e[1] = p.ts
            e[3] += 1
            e[4] += p.plen
            if len(e[2]) < 2000:
                e[2].add(hash(p.payload[24:]))

    def _arp(self, p: Pkt) -> None:
        op, mac, ip, _ = p.arp
        if ip == "0.0.0.0" or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return
        m = self.arp[ip]
        if len(m) < 20:
            m.setdefault(mac, [p.ts, 0, 0])
        if mac in m:
            m[mac][1] = p.ts
            m[mac][2] += 1

    def _frag(self, p: Pkt) -> None:
        ident, off, ln, data = p.frag
        k = (p.src, p.dst, ident, p.proto)
        e = self.frags.get(k)
        if e is None or p.ts - e["ts"] > 30:
            if len(self.frags) > 5000:
                self.frags.clear()
            e = self.frags[k] = {"ts": p.ts, "parts": []}
        for o, piece in e["parts"]:
            a, b = max(o, off), min(o + len(piece), off + len(data))
            if a < b and piece[a - o:b - o] != data[a - off:b - off]:
                self.fragbad.setdefault((p.src, p.dst), p.ts)
        if len(e["parts"]) < 64:
            e["parts"].append((off, data))

    # -- conclusions ---------------------------------------------------------

    def finish(self) -> dict:
        out: List[Finding] = list(self.hits.values())
        for fn in (self._f_watch, self._f_beacon, self._f_dns, self._f_scan, self._f_flood, self._f_arp, self._f_llmnr,
                   self._f_exfil, self._f_logins, self._f_ping, self._f_ports, self._f_tls, self._f_misc):
            out.extend(fn())
        out.sort(key=lambda f: (SEV.index(f.sev), f.first))
        return self._results(out)

    def _label(self, ip: str) -> str:
        n = self.names.get(ip)
        return "%s (%s)" % (n, ip) if n and n != ip else ip

    def _f_watch(self) -> List[Finding]:
        if not self.watch:
            return []
        out = []
        for ip in self.hosts:
            if ip in self.watch:
                peer = next((f for f in self.flows.values() if ip in (f.client, f.server)), None)
                who = (peer.client if peer.server == ip else peer.server) if peer else "?"
                out.append(Finding("ioc", "CRITICAL", "Contact with a watch-listed address",
                                   "%s talked to %s. %s" % (who, ip, self.watch[ip]), who, ip, flt(ip),
                                   peer.first if peer else 0, peer.last if peer else 0, [], [("ip", ip)]))
        seen = set()
        for (name, _), n in self.dns_q.items():
            parts = name.split(".")
            for i in range(len(parts) - 1):
                d = ".".join(parts[i:])
                if d in self.watch and d not in seen:
                    seen.add(d)
                    out.append(Finding("ioc", "CRITICAL", "Lookup of a watch-listed domain",
                                       "%s was looked up %s. %s" % (name, times(n), self.watch[d]), "", name,
                                       'dns.qry.name contains "%s"' % d, self.first or 0, 0, [], [("domain", d)]))
        for t in self.tls:
            for k in ("ja3", "ja4", "sni"):
                v = t[k]
                if v and v in self.watch and (k, v) not in seen and not (k == "sni" and v in seen):
                    seen.add((k, v))
                    out.append(Finding("ioc", "CRITICAL", "Encrypted connection matches your watch list",
                                       "%s connected to %s. %s: %s. %s" % (t["client"], t["sni"] or t["server"], k.upper(), v,
                                                                           self.watch[v]),
                                       t["client"], t["server"], flt(t["client"], t["server"]) + " && tls", t["ts"]))
        return out

    def _f_beacon(self) -> List[Finding]:
        out = []
        for (c, s, port, proto), (_, ev) in self.events.items():
            if len(ev) < 10:
                continue
            ev = sorted(ev)
            gaps = [b - a for a, b in zip(ev, ev[1:])]
            med = statistics.median(gaps)
            if med < 2 or ev[-1] - ev[0] < 60:
                continue
            # Ignore the odd missed or doubled check-in, but require most gaps to agree.
            near = [g for g in gaps if 0.5 * med <= g <= 1.5 * med]
            if len(near) < 0.85 * len(gaps) or len(near) < 8:
                continue
            cv = statistics.pstdev(near) / statistics.mean(near)
            if cv < 0.10 and len(ev) >= 12:
                sev = "HIGH"
            elif cv < 0.15 or (cv < 0.30 and len(ev) >= 30):
                sev = "MEDIUM"
            else:
                continue
            if zone(c) == "external":
                sev = "MEDIUM" if sev == "HIGH" else "LOW"
            wob = "almost no variation" if cv < 0.02 else "about %d%% variation" % round(cv * 100)
            out.append(Finding("beacon", sev, "Regular check-ins to an outside address",
                               "%s contacted %s on port %d every %s, %d times, with %s." % (
                                   c, self._label(s), port, span(statistics.mean(near)), len(ev), wob),
                               c, s, flt(c, s) + " && %s.port == %d" % (PROTO[proto].lower(), port), ev[0], ev[-1], [],
                               [("ip", s)] + ([("domain", self.names[s])] if s in self.names else [])))
        return out

    def _f_dns(self) -> List[Finding]:
        out = []
        for (c, b), s in self.dns_by.items():
            u = len(s["subs"])
            if u < 10:
                continue
            odd = s["types"]["TXT"] + s["types"]["NULL"] + s["types"]["CNAME"] + s["types"]["MX"]
            sev = "CRITICAL" if u >= 50 and odd > s["n"] / 2 else "HIGH"
            known = any(b == k or b.endswith("." + k) for k in DNS_KNOWN)
            if known:
                sev = "LOW"
            out.append(Finding("dns_tunnel", sev, "Possible data hidden in DNS lookups",
                               "%s looked up %d different machine-made names under %s, carrying about %s.%s" % (
                                   c, u, b, human(s["bytes"]), " This domain belongs to a well-known service." if known else ""),
                               c, b, 'ip.addr == %s && dns.qry.name contains "%s"' % (c, b) if ":" not in c else
                               'dns.qry.name contains "%s"' % b, s["first"], s["last"], s["sample"],
                               [] if known else [("domain", b)]))
        for c, names in self.nx.items():
            ok = self.dns_ok[c]
            if len(names) >= 20 and len(names) > ok:
                look = [n for n in names if len(n.split(".")[0]) >= 8 and entropy(n.split(".")[0]) > 2.7]
                out.append(Finding("dga", "HIGH" if len(look) > len(names) / 2 else "MEDIUM",
                                   "Many lookups for domains that do not exist",
                                   "%s asked for %d different domains that do not exist, against %d that worked." % (
                                       c, len(names), ok), c, "", flt(c) + " && dns.flags.rcode == 3", self.first or 0,
                                   self.last or 0, sorted(names)[:6]))
        return out

    def _f_scan(self) -> List[Finding]:
        out = []
        ports: Dict[tuple, list] = defaultdict(lambda: [set(), set(), 9e18, 0.0])
        hosts: Dict[tuple, list] = defaultdict(lambda: [set(), set(), 9e18, 0.0])
        for f in self.flows.values():
            if f.proto != TCP or not f.syn:
                continue
            for d, k, v in ((ports, (f.client, f.server), f.port), (hosts, (f.client, f.port), f.server)):
                e = d[k]
                e[0].add(v)
                if f.synack:
                    e[1].add(v)
                e[2], e[3] = min(e[2], f.first), max(e[3], f.first)
        for (c, s), (tried, ok, a, b) in ports.items():
            if len(tried) >= 15 and (len(ok) < len(tried) / 2 or len(tried) >= 100):
                out.append(Finding("scan", "HIGH", "Port scan of one computer",
                                   "%s tried %d ports on %s in %s. %s answered." % (
                                       c, len(tried), s, span(b - a), len(ok) or "None"), c, s,
                                   flt(c, s) + " && tcp.flags.syn == 1", a, b,
                                   ["Open: " + ", ".join(map(str, sorted(ok)[:30]))] if ok else []))
        for (c, port), (tried, ok, a, b) in hosts.items():
            if len(tried) >= 15 and len(ok) < len(tried) / 2:
                out.append(Finding("scan", "HIGH", "Sweep across many computers",
                                   "%s tried port %d (%s) on %d computers in %s. %s answered." % (
                                       c, port, SERVICE.get(port, "unknown"), len(tried), span(b - a), len(ok) or "None"),
                                   c, "", flt(c) + " && tcp.dstport == %d && tcp.flags.syn == 1" % port, a, b,
                                   sorted(tried)[:8]))
        for (c, s), pp in self.unreach.items():
            if len(pp) >= 15:
                out.append(Finding("scan", "HIGH", "UDP port scan of one computer",
                                   "%s probed at least %d closed UDP ports on %s." % (c, len(pp), s), c, s,
                                   flt(c, s) + " && (udp || icmp)", self.first or 0, self.last or 0))
        return out

    def _f_flood(self) -> List[Finding]:
        t: Dict[tuple, list] = defaultdict(lambda: [0, 0, set(), 9e18, 0.0])
        for f in self.flows.values():
            if f.proto == TCP and f.syn:
                e = t[(f.server, f.port)]
                e[0] += 1
                e[1] += f.est
                if len(e[2]) < 10000:
                    e[2].add(f.client)
                e[3], e[4] = min(e[3], f.first), max(e[4], f.first)
        return [Finding("syn_flood", "HIGH", "Connection flood against one service",
                        "%s port %d received %d connection attempts from %s in %s, and %d%% never completed." % (
                            s, port, n, count(len(src), "address", "addresses"), span(b - a), round(100 * (1 - est / n))), "", s,
                        flt(s) + " && tcp.dstport == %d && tcp.flags.syn == 1" % port, a, b)
                for (s, port), (n, est, src, a, b) in t.items()
                if n >= 500 and est < n * 0.2 and n / max(1.0, b - a) >= 20]

    def _f_arp(self) -> List[Finding]:
        out = []
        for ip, macs in self.arp.items():
            live = {m: v for m, v in macs.items() if v[2] >= 2} if len(macs) > 1 else {}
            if len(live) < 2:
                continue
            vrrp = any(m.startswith(("00:00:5e:00:01", "00:00:0c:07:ac", "00:00:5e:00:02")) for m in live)
            s = sorted(live.values())
            overlap = any(s[i + 1][0] < s[i][1] for i in range(len(s) - 1))
            out.append(Finding("arp", "LOW" if vrrp else "HIGH" if overlap else "MEDIUM",
                               "Two devices claim the same address",
                               "%s was claimed by %s%s." % (ip, " and ".join(sorted(live)),
                                                            ", one of them a router failover address" if vrrp else
                                                            " at the same time" if overlap else " one after the other"),
                               ip, "", "arp.src.proto_ipv4 == " + ip, s[0][0], max(v[1] for v in live.values())))
        return out

    def _f_llmnr(self) -> List[Finding]:
        return [Finding("llmnr", "CRITICAL" if len(n) >= 5 else "HIGH", "One computer is answering for everyone\u2019s names",
                        "%s answered lookups for %d different names." % (ip, len(n)), ip, "", flt(ip) + " && llmnr",
                        min(n.values()), max(n.values()), sorted(n)[:8]) for ip, n in self.llmnr.items() if len(n) >= 3]

    def _f_exfil(self) -> List[Finding]:
        t: Dict[tuple, list] = defaultdict(lambda: [0, 0, 9e18, 0.0, set()])
        for f in self.flows.values():
            if zone(f.server) == "external" and zone(f.client) == "internal":
                a, b, up, down = f.client, f.server, f.c_data, f.s_data
            elif zone(f.client) == "external" and zone(f.server) == "internal":
                a, b, up, down = f.server, f.client, f.s_data, f.c_data
                if f.port in (80, 443, 8080, 8443, 25, 53):        # a public server doing its job
                    continue
            else:
                continue
            e = t[(a, b)]
            e[0] += up
            e[1] += down
            e[2], e[3] = min(e[2], f.first), max(e[3], f.last)
            e[4].add(f.port)
        return [Finding("exfil", "HIGH" if up >= 10 * self.exfil_bytes else "MEDIUM", "Large upload to an outside address",
                        "%s sent %s to %s and received %s back, over %s." % (a, human(up), self._label(b), human(down), span(l - s)),
                        a, b, flt(a, b), s, l, [], [("ip", b)])
                for (a, b), (up, down, s, l, _) in t.items() if up >= self.exfil_bytes and up > 5 * down]

    def _f_logins(self) -> List[Finding]:
        out = []
        tries: Dict[tuple, list] = defaultdict(lambda: [0, 9e18, 0.0])
        admin: Dict[str, list] = defaultdict(lambda: [set(), set(), 9e18, 0.0])
        for f in self.flows.values():
            if f.proto != TCP or not f.synack:
                continue
            if f.port in LOGIN_PORTS and f.pkts < 200:
                e = tries[(f.client, f.server, f.port)]
                e[0] += 1
                e[1], e[2] = min(e[1], f.first), max(e[2], f.last)
            if f.port in ADMIN_PORTS and zone(f.client) == zone(f.server) == "internal":
                e = admin[f.client]
                e[0].add(f.server)
                e[1].add(ADMIN_PORTS[f.port])
                e[2], e[3] = min(e[2], f.first), max(e[3], f.last)
        for (c, s, port), (n, a, b) in tries.items():
            if n >= 20 and n / max(1.0, (b - a) / 60) >= 3:
                out.append(Finding("brute", "HIGH", "Repeated login attempts",
                                   "%s opened %d short %s connections to %s in %s." % (c, n, LOGIN_PORTS[port], s, span(b - a)),
                                   c, s, flt(c, s) + " && tcp.port == %d" % port, a, b))
        for c, (dst, how, a, b) in admin.items():
            if len(dst) >= 5:
                out.append(Finding("lateral", "HIGH" if len(dst) >= 10 else "MEDIUM", "One computer reached many others",
                                   "%s connected to %d internal computers using %s." % (c, len(dst), ", ".join(sorted(how))),
                                   c, "", flt(c) + " && (" + " || ".join("tcp.dstport == %d" % p for p in sorted(ADMIN_PORTS)) + ")",
                                   a, b, sorted(dst)[:8]))
        return out

    def _f_ping(self) -> List[Finding]:
        return [Finding("icmp_tunnel", "HIGH" if len(u) >= 50 else "MEDIUM", "Possible data hidden in ping",
                        "%d pings between %s and %s carried %d different contents, %s in total." % (
                            n, a, b, len(u), human(size)), src, b if src == a else a, flt(a, b) + " && (icmp || icmpv6)", s, l)
                for (a, b), (s, l, u, n, size, src) in self.pings.items() if len(u) >= 15 and len(u) > n * 0.4]

    def _f_ports(self) -> List[Finding]:
        out, seen = [], set()
        for f in self.flows.values():
            k = (f.client, f.server, f.port)
            if (f.proto == TCP and f.port in C2_PORTS and f.synack and f.c_data and f.s_data and k not in seen):
                seen.add(k)
                out.append(Finding("port", "MEDIUM", "Connection on a port favored by remote-control tools",
                                   "%s exchanged data with %s on port %d." % (f.client, self._label(f.server), f.port), f.client,
                                   f.server, flt(f.client, f.server) + " && tcp.port == %d" % f.port, f.first, f.last, [],
                                   [("ip", f.server)] if zone(f.server) == "external" else []))
        return out

    def _f_tls(self) -> List[Finding]:
        out = []
        old: Dict[tuple, list] = {}
        fp: Dict[tuple, dict] = {}
        for t in self.tls:
            v = t["negotiated"]
            if v and v < 0x0303:
                old.setdefault((t["server"], t["port"], v), [t["ts"], t["ts"], set(), t["sni"]])
                e = old[(t["server"], t["port"], v)]
                e[1] = t["ts"]
                e[2].add(t["client"])
            if t["ja3"] in JA3_KNOWN:
                fp.setdefault((t["client"], t["server"], t["ja3"]), t)
        for (s, port, v), (a, b, cl, sni) in old.items():
            out.append(Finding("old_tls", "HIGH" if v <= 0x0300 else "MEDIUM" if zone(s) == "internal" else "LOW",
                               "Outdated encryption (%s)" % TLS_NAME.get(v, hex(v)),
                               "%s on port %d agreed to %s with %s." % (
                                   "%s (%s)" % (sni, s) if sni else self._label(s), port, TLS_NAME.get(v, hex(v)),
                                   count(len(cl), "computer", "computers")), "", s, flt(s) + " && tls.handshake.type == 2", a, b))
        for (c, s, j), t in fp.items():
            out.append(Finding("ja3", "MEDIUM", "Connection resembles %s" % JA3_KNOWN[j],
                               "%s connected to %s with a fingerprint published for %s." % (c, t["sni"] or s, JA3_KNOWN[j]), c, s,
                               flt(c, s) + " && tls", t["ts"], 0, ["JA3 " + j], [("ip", s)]))
        return out

    def _f_misc(self) -> List[Finding]:
        out = []
        for (c, s), f in self.telnet.items():
            out.append(Finding("telnet", "HIGH" if zone(s) == "external" else "MEDIUM", "Unencrypted Telnet session",
                               "%s used Telnet to control %s." % (c, s), c, s, flt(c, s) + " && telnet", f.first, f.last))
        for (c, com), (ts, srv) in self.snmp.items():
            dflt = com.lower() in ("public", "private")
            out.append(Finding("snmp", "MEDIUM" if dflt else "LOW",
                               "Default SNMP password in use" if dflt else "SNMP password sent without encryption",
                               "%s queried %s using %s." % (
                                   c, count(len(srv), "device", "devices"),
                                   "the factory-default community string \u201c%s\u201d" % com if dflt else
                                   "an unencrypted community string" + (" \u201c%s\u201d" % com if self.show else "")), c, "", flt(c) + " && snmp", ts, 0, sorted(srv)[:8]))
        for (a, b), ts in self.fragbad.items():
            out.append(Finding("frag", "HIGH", "Overlapping packet pieces that disagree",
                               "%s sent %s packet fragments that overlap with different contents." % (a, b), a, b,
                               flt(a, b) + " && ip.frag_offset > 0", ts))
        return out

    # -- results -------------------------------------------------------------

    def _results(self, found: List[Finding]) -> dict:
        sev = Counter(f.sev for f in found)
        keep = 1.0
        for s, w in (("CRITICAL", .75), ("HIGH", .5), ("MEDIUM", .12), ("LOW", .03)):
            keep *= (1 - w) ** min(sev[s], 6)
        level = next((s for s in SEV if sev[s]), "NONE")
        head, text = VERDICT[level]
        conv: Dict[tuple, list] = {}
        for f in self.flows.values():
            k = (f.client, f.server, f.port, f.proto)
            e = conv.get(k)
            if e is None:
                e = conv[k] = [0, 0, 0, f.first, f.last, "", "", 0]
            e[0] += 1
            e[1] += f.c_bytes
            e[2] += f.s_bytes
            e[3], e[4] = min(e[3], f.first), max(e[4], f.last)
            e[5] = e[5] or f.app
            e[6] = e[6] or f.name
            e[7] += f.pkts
        cl = [{"client": k[0], "server": k[1], "port": k[2], "protocol": PROTO[k[3]],
               "service": e[5] or SERVICE.get(k[2], ""), "name": e[6] or self.names.get(k[1], ""), "connections": e[0],
               "packets": e[7], "bytes_sent": e[1], "bytes_received": e[2], "first": when(e[3]), "last": when(e[4])}
              for k, e in sorted(conv.items(), key=lambda x: -(x[1][1] + x[1][2]))]
        hl = [{"address": ip, "name": self.names.get(ip, ""), "zone": zone(ip), "bytes_sent": h[0], "bytes_received": h[1],
               "packets": h[2] + h[3]} for ip, h in sorted(self.hosts.items(), key=lambda x: -(x[1][0] + x[1][1]))]
        tls_seen: Dict[tuple, dict] = {}
        pq_offer = pq_used = done = 0
        for t in self.tls:
            pq_offer += bool(t["pq"])
            pq_used += bool(t.get("pq_used"))
            done += bool(t["negotiated"])
            k = (t["client"], t["sni"] or t["server"], t["ja4"], t["negotiated"])
            e = tls_seen.get(k)
            if e is None:
                tls_seen[k] = {"client": t["client"], "server": t["server"], "name": t["sni"],
                               "version": TLS_NAME.get(t["negotiated"] or t["version"], "unknown"), "ja4": t["ja4"],
                               "ja3": t["ja3"], "post_quantum": t.get("pq_used") or "", "count": 1}
            else:
                e["count"] += 1
        ind, seen = [], set()
        for f in found:
            if f.sev == "LOW":
                continue
            for t, v in f.indicators:
                t = "ip" if _is_ip(v) else t
                v = v.split(":")[0] if t == "domain" else v
                if v and (t, v) not in seen and not (t == "ip" and zone(v) != "external"):
                    seen.add((t, v))
                    ind.append({"type": t, "value": v, "from": f.title, "severity": f.sev})
        dur = (self.last or 0) - (self.first or 0)
        n = 96
        step = max(dur, 1e-6) / n
        bars = [0] * n
        for k, v in self._tl.items():
            i = int((self._t0 + (k + .5) * self._tw - (self.first or 0)) / step) if dur else 0
            bars[min(n - 1, max(0, i))] += v
        bad = sum(c for l, c in self.links.items() if l not in SUPPORTED_LINKS)
        if bad:
            self.warnings.append("%s of a type this tool cannot read (link type %s). Wi-Fi monitor-mode captures are not "
                                 "supported." % (count(bad, "packet is", "packets are"), ", ".join(
                                     str(l) for l in self.links if l not in SUPPORTED_LINKS)))
        return {
            "tool": TOOL, "version": __version__, "generated": when(time.time()),
            "verdict": {"level": level, "headline": head, "text": text, "score": round(100 * (1 - keep)),
                        "counts": {s: sev[s] for s in SEV}},
            "capture": {"packets": self.packets, "bytes": self.bytes, "start": when(self.first or 0),
                        "end": when(self.last or 0), "start_ts": self.first or 0.0, "duration_seconds": round(dur, 6),
                        "duration": span(dur), "hosts": len(self.hosts), "connections": len(self.flows),
                        "tunnels": dict(self.tunnels), "timeline": bars},
            "findings": [dict(f.to_dict(), first_ts=f.first, last_ts=f.last) for f in found],
            "indicators": ind, "protocols": [{"name": k, "packets": v} for k, v in self.protos.most_common()],
            "hosts": hl, "conversations": cl,
            "dns": [{"name": k[0], "type": k[1], "count": v} for k, v in self.dns_q.most_common()],
            "tls": sorted(tls_seen.values(), key=lambda x: -x["count"]),
            "tls_summary": {"handshakes": len(self.tls), "completed": done, "offer_post_quantum": pq_offer, "used_post_quantum": pq_used},
            "http": self.http, "warnings": self.warnings,
        }


VERDICT = {
    "CRITICAL": ("Act on this now", "At least one finding needs a response today. Start at the top."),
    "HIGH": ("Investigate this", "There are strong signs of trouble. Each needs someone to confirm or rule out."),
    "MEDIUM": ("Worth a look", "Nothing points to a clear attack, but some things should be checked."),
    "LOW": ("Minor housekeeping", "Only small hygiene items turned up."),
    "NONE": ("Nothing stood out", "None of the checks found a problem. That does not prove the network is clean, "
                                  "only that this capture shows none of the patterns this tool looks for."),
}


def _ber(d: bytes, i: int, tag: int) -> Tuple[int, int]:
    """Return (start, length) of a BER value, checking its tag."""
    if d[i] != tag:
        raise ValueError("unexpected tag")
    n = d[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if not k or k > 4:
            raise ValueError("bad length")
        n = int.from_bytes(d[i:i + k], "big")
        i += k
    return i, n


@lru_cache(maxsize=65536)
def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def flt(a: str, b: str = "") -> str:
    def one(x):
        return ("ipv6.addr == " if ":" in x else "ip.addr == ") + x
    return one(a) + (" && " + one(b) if b else "")


def count(n: int, one: str, many: str) -> str:
    return "%s %s" % (format(n, ","), one if n == 1 else many)


def times(n: int) -> str:
    return "once" if n == 1 else "%d times" % n


def analyze(path: str, **kw) -> dict:
    """Analyze a capture file and return the results as a dictionary."""
    r = CaptureReader(path)
    a = Analyzer(**kw)
    t = time.time()
    for ts, link, data, wire in r:
        a.feed(ts, link, data, wire)
    if not a.packets:
        raise CaptureError("There are no packets in this file.")
    a.warnings = r.warnings + a.warnings
    res = a.finish()
    res["capture"].update(file=os.path.basename(path), size=os.path.getsize(path), format=r.format,
                          seconds=round(time.time() - t, 2))
    return res


def load_watchlist(path: str) -> Dict[str, str]:
    """One indicator per line: IP, domain, JA3 or JA4, then an optional comma and note."""
    out = {}
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for ln in f:
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                v, _, note = ln.partition(",")
                v = v.strip().lower().replace("[.]", ".").replace("hxxp", "http")
                v = re.sub(r"^https?://", "", v).split("/")[0]
                out[v] = note.strip()
    return out


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

CSS = """
:root{--bg:#f4f6f8;--card:#fff;--ink:#16202c;--mut:#5b6877;--line:#dde3ea;--navy:#0e1f33;--acc:#0b6bcb;--code:#eef2f6;
--c:#b3261e;--h:#b45309;--m:#8a6d00;--l:#4a5b6c;--n:#1b7f4d}
@media (prefers-color-scheme:dark){:root{--bg:#0c131b;--card:#141d27;--ink:#e6ecf2;--mut:#9aa8b7;--line:#263341;--navy:#0a1624;
--acc:#6cb2ff;--code:#0f1720;--c:#ff8a80;--h:#ffb35c;--m:#e8cf5a;--l:#a8b8c8;--n:#6fd6a0}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.w{max-width:1080px;margin:0 auto;padding:0 20px}
header{background:var(--navy);color:#fff;padding:18px 0 30px}
.top{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;font-size:14px;color:#b9c7d6}
.top b{color:#fff;letter-spacing:.02em}.top a{color:#b9c7d6}
h1{font-size:clamp(30px,5vw,44px);line-height:1.1;margin:26px 0 8px;letter-spacing:-.02em;text-wrap:balance}
header p{margin:0;color:#d3dde7;max-width:62ch;font-size:18px}
.tally{display:flex;gap:10px;flex-wrap:wrap;margin-top:20px}
.tally span{background:rgba(255,255,255,.09);border-radius:6px;padding:6px 12px;font-size:15px}.tally b{font-size:17px}
h2{font-size:22px;margin:38px 0 12px;letter-spacing:-.01em}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:-16px;overflow:hidden}
.facts div{padding:14px 18px}.facts b{display:block;font-size:20px;font-variant-numeric:tabular-nums}.facts span{color:var(--mut);font-size:14px}
.warn{border-color:var(--h);padding:12px 18px;margin-top:16px}
.f{margin-bottom:10px;overflow:hidden}.f summary{cursor:pointer;padding:14px 18px;display:grid;grid-template-columns:92px 1fr;gap:4px 14px;list-style:none}
.f summary::-webkit-details-marker{display:none}.f summary:hover{background:var(--code)}
.f summary strong{font-size:17px;line-height:1.35}.f summary p{grid-column:2;margin:0;color:var(--mut);overflow-wrap:anywhere}
.s{font-weight:700;font-size:13px;padding-top:3px}.CRITICAL{color:var(--c)}.HIGH{color:var(--h)}.MEDIUM{color:var(--m)}.LOW{color:var(--l)}.NONE{color:var(--n)}
.b{padding:4px 18px 18px;display:grid;grid-template-columns:1fr 1fr;gap:14px 28px;border-top:1px solid var(--line)}
.b h3{font-size:14px;margin:12px 0 3px;color:var(--mut);font-weight:600}.b p{margin:0}.b .x{grid-column:1/-1}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13.5px}
.cp{display:flex;gap:8px;align-items:stretch}.cp code{flex:1;background:var(--code);border-radius:6px;padding:9px 12px;overflow-wrap:anywhere}
button,.btn{font:inherit;font-size:15px;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:7px;padding:8px 14px;cursor:pointer;text-decoration:none;display:inline-block}
button:hover,.btn:hover{border-color:var(--acc)}button:focus-visible,summary:focus-visible,input:focus-visible,a:focus-visible,textarea:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
.pri{background:#0b6bcb;border-color:#0b6bcb;color:#fff;font-weight:600}
ul.sm{margin:0;padding:0;list-style:none}ul.sm li{overflow-wrap:anywhere}
.tl{padding:16px 18px 10px}.tl svg{display:block;width:100%;height:110px}.tl .ax{display:flex;justify-content:space-between;color:var(--mut);font-size:13px;gap:10px}
.sec>summary{cursor:pointer;padding:14px 18px;font-weight:600;font-size:17px}.sec{margin-bottom:10px}.sec>summary span{color:var(--mut);font-weight:400;font-size:15px}
.in{padding:0 18px 16px}.in input{font:inherit;width:100%;max-width:340px;padding:8px 11px;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--ink);margin-bottom:10px}
.sc{overflow-x:auto;max-height:560px}table{border-collapse:collapse;width:100%;font-size:14.5px}
th{text-align:left;color:var(--mut);font-weight:600;position:sticky;top:0;background:var(--card);white-space:nowrap}
th,td{padding:7px 14px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td{overflow-wrap:anywhere;min-width:70px}
footer{color:var(--mut);font-size:14px}footer.w{padding-top:34px;padding-bottom:46px}footer a,main a:not(.btn){color:var(--acc)}
@media (max-width:640px){.f summary{grid-template-columns:1fr}.f summary p{grid-column:1}.b{grid-template-columns:1fr}.cp{flex-direction:column}h1{margin-top:18px}}
@media print{:root{--bg:#fff;--card:#fff;--ink:#111;--mut:#444;--line:#ccc;--code:#f3f3f3}body{font-size:11pt}header{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.cp button,.in input,.no-print{display:none}.f,.tl{break-inside:avoid}.sc{max-height:none;overflow:visible}}
"""

JS = """
document.addEventListener('click',function(e){var b=e.target.closest('[data-copy]');if(!b)return;var t=b.previousElementSibling.textContent;
function ok(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy'},1500)}
if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(ok)}else{var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove();ok()}});
document.addEventListener('input',function(e){var i=e.target;if(!i.matches('[data-filter]'))return;var q=i.value.toLowerCase();
i.parentNode.querySelectorAll('tbody tr').forEach(function(r){r.hidden=r.textContent.toLowerCase().indexOf(q)<0})});
var was=[];window.addEventListener('beforeprint',function(){was=[];document.querySelectorAll('details.f').forEach(function(d){was.push([d,d.open]);d.open=true})});
window.addEventListener('afterprint',function(){was.forEach(function(x){x[0].open=x[1]})});
"""

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
       "base-uri 'none'; form-action 'none'")


def esc(x: Any) -> str:
    return html.escape(str(x), quote=True)


def _page(title: str, body: str, csp: str = CSP, script: str = JS) -> str:
    return ("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            '<meta http-equiv=Content-Security-Policy content="%s"><title>%s</title><style>%s</style></head><body>%s<script>%s</script></body></html>'
            % (csp, esc(title), CSS, body, script))


def _table(title: str, rows: List[dict], cols: List[Tuple[str, str, str]], note: str = "", limit: int = 250) -> str:
    """cols: (key, heading, kind) where kind is text, mono, num or bytes."""
    if not rows:
        return ""
    th = "".join("<th%s>%s</th>" % (" class=n" if k in ("num", "bytes") else "", esc(h)) for _, h, k in cols)
    tr = []
    for r in rows[:limit]:
        td = []
        for key, _, k in cols:
            v = r.get(key, "")
            td.append("<td class=n>%s</td>" % (human(v) if k == "bytes" else format(v, ",")) if k in ("num", "bytes")
                      else "<td%s>%s</td>" % (" class=mono" if k == "mono" else "", esc(v)))
        tr.append("<tr>" + "".join(td) + "</tr>")
    more = " Showing the first %d. The JSON and CSV exports have them all." % limit if len(rows) > limit else ""
    return ("<details class='card sec'><summary>%s <span>%s</span></summary><div class=in>%s<input data-filter type=search "
            "aria-label='Filter %s' placeholder='Filter this table'><div class=sc><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div></div></details>"
            % (esc(title), format(len(rows), ","), "<p>%s%s</p>" % (note, more) if note or more else "", esc(title.lower()), th, "".join(tr)))


def _timeline_svg(r: dict) -> str:
    c, bars = r["capture"], r["capture"]["timeline"]
    if c["duration_seconds"] <= 0 or not any(bars):
        return ""
    top, n = max(bars), len(bars)
    out = []
    for i, v in enumerate(bars):
        if v:
            h = max(1.5, 78 * v / top)
            out.append("<rect x='%.2f' y='%.1f' width='%.2f' height='%.1f' fill='var(--acc)' opacity='.55'/>" % (
                i * 960 / n + .6, 108 - h, 960 / n - 1.2, h))
    dur = c["duration_seconds"]
    marks = [f for f in r["findings"] if f["severity"] in ("CRITICAL", "HIGH")][:12]
    for i, f in enumerate(marks):
        a = 960 * min(1, max(0, (f["first_ts"] - c["start_ts"]) / dur))
        b = 960 * min(1, max(0, (f["last_ts"] - c["start_ts"]) / dur))
        out.append("<rect x='%.1f' y='%.1f' width='%.1f' height='3' rx='1.5' fill='var(--%s)'><title>%s</title></rect>" % (
            min(a, 954), 1 + i * 2.1 if len(marks) > 6 else 1 + i * 4.4, max(6, b - a), f["severity"][0].lower(), esc(f["title"])))
    return ("<h2>When it happened</h2><div class='card tl'><svg viewBox='0 0 960 110' preserveAspectRatio=none role=img "
            "aria-label='Traffic over time with serious findings marked'>%s</svg><div class=ax><span>%s</span><span>%s</span></div>"
            "<div class=ax><span>Blue bars: traffic, up to %s per step.%s</span></div></div>"
            % ("".join(out), esc(c["start"]), esc(c["end"]), human(top),
               " Lines above: when critical and high findings were active." if marks else ""))


def render_report(r: dict, nav: str = "") -> str:
    c, v = r["capture"], r["verdict"]
    tally = "".join("<span><b>%d</b> %s</span>" % (n, s.lower()) for s, n in v["counts"].items() if n)
    fs = []
    for i, f in enumerate(r["findings"]):
        extra = ""
        if f["samples"]:
            extra = "<div class=x><h3>Examples</h3><ul class='sm mono'>%s</ul></div>" % "".join("<li>%s</li>" % esc(s) for s in f["samples"])
        mit = "MITRE ATT&amp;CK %s, %s. " % (esc(f["mitre_id"]), esc(f["mitre_name"])) if f["mitre_id"] else ""
        t = esc(f["first_seen"]) + ("" if f["first_seen"] == f["last_seen"] else " to " + esc(f["last_seen"]))
        fs.append("<details class='card f'%s><summary><span class='s %s'>%s</span><strong>%s</strong><p>%s</p></summary><div class=b>"
                  "<div><h3>Why it matters</h3><p>%s</p></div><div><h3>What to do</h3><p>%s</p></div>%s"
                  "<div class=x><h3>Check it yourself in Wireshark</h3><div class=cp><code>%s</code><button type=button data-copy>Copy</button></div></div>"
                  "<div class=x style='color:var(--mut);font-size:14px'>%sSeen %s.</div></div></details>" % (
                      " open" if i < 3 else "", f["severity"], f["severity"].title(), esc(f["title"]), esc(f["seen"]), esc(f["why"]),
                      esc(f["do"]), extra, esc(f["wireshark_filter"]), mit, t))
    warn = "".join("<div class='card warn'>%s</div>" % esc(w) for w in r["warnings"])
    ts = r["tls_summary"]
    pq = ""
    if ts["handshakes"]:
        pq = "%d of %d encrypted connections offered post-quantum key exchange, and %d used it." % (
            ts["offer_post_quantum"], ts["handshakes"], ts["used_post_quantum"])
    body = ("<header><div class=w><div class=top><b>%s</b><span>%s</span></div><h1>%s</h1><p>%s</p><div class=tally>%s</div></div></header>"
            "<main class=w><div class='card facts'><div><b>%s</b><span>packets</span></div><div><b>%s</b><span>of traffic</span></div>"
            "<div><b>%s</b><span>long</span></div><div><b>%s</b><span>addresses</span></div><div><b>%s</b><span>connections</span></div></div>%s%s"
            % (esc(TOOL), nav or esc(c.get("file", "")), esc(v["headline"]), esc(v["text"]), tally, format(c["packets"], ","), human(c["bytes"]),
               esc(c["duration"]), format(c["hosts"], ","), format(c["connections"], ","), warn,
               "<h2>Findings, most serious first</h2>" + "".join(fs) if fs else ""))
    body += _timeline_svg(r) + "<h2>The details</h2>"
    body += _table("Addresses and domains to check", r["indicators"], [("value", "Indicator", "mono"), ("type", "Type", "text"), ("from", "From finding", "text"), ("severity", "Severity", "text")],
                   "Look these up before blocking anything. Some may be legitimate.")
    body += _table("Computers", r["hosts"], [("address", "Address", "mono"), ("name", "Name seen", "text"), ("zone", "Where", "text"), ("bytes_sent", "Sent", "bytes"), ("bytes_received", "Received", "bytes"), ("packets", "Packets", "num")])
    body += _table("Conversations", r["conversations"], [("client", "From", "mono"), ("server", "To", "mono"), ("port", "Port", "text"), ("service", "Service", "text"), ("name", "Name", "text"), ("bytes_sent", "Sent", "bytes"), ("bytes_received", "Received", "bytes"), ("connections", "Times", "num")])
    body += _table("DNS lookups", r["dns"], [("name", "Name", "mono"), ("type", "Type", "text"), ("count", "Times", "num")])
    body += _table("Encrypted connections", r["tls"], [("client", "From", "mono"), ("name", "Site", "text"), ("server", "Address", "mono"), ("version", "Version", "text"), ("ja4", "JA4 fingerprint", "mono"), ("post_quantum", "Post-quantum", "text"), ("count", "Times", "num")], pq)
    body += _table("Web requests (unencrypted)", r["http"], [("client", "From", "mono"), ("method", "Method", "text"), ("host", "Site", "text"), ("uri", "Path", "mono"), ("agent", "Program", "text")])
    body += _table("Traffic types", r["protocols"], [("name", "Type", "text"), ("packets", "Packets", "num")])
    body += ("</main><footer class=w>%s packets from <span class=mono>%s</span> analyzed on %s. Times are UTC. Automated checks miss things and raise false alarms, "
             "so confirm each finding before acting on it.<br>%s %s by Security 360, LLC DBA NEATLABS\u2122, a Veteran-Owned Small Business. "
             "<a href='https://neatlabs.ai'>neatlabs.ai</a></footer>" % (format(c["packets"], ","), esc(c.get("file", "")), esc(r["generated"]), esc(TOOL), __version__))
    return _page("%s: %s" % (v["headline"], c.get("file", "")), body)


# ---------------------------------------------------------------------------
# Other exports
# ---------------------------------------------------------------------------

def to_stix(r: dict) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    me = "identity--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://neatlabs.ai"))
    objs: List[dict] = [{"type": "identity", "spec_version": "2.1", "id": me, "created": now, "modified": now, "name": TOOL,
                         "identity_class": "system"}]
    for i in r["indicators"]:
        v = i["value"].replace("\\", "\\\\").replace("'", "\\'")
        kind = "domain-name" if i["type"] == "domain" else "ipv6-addr" if ":" in v else "ipv4-addr"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid4()), "created": now, "modified": now,
                     "created_by_ref": me, "name": i["value"], "description": "%s (%s). Unconfirmed lead from automated analysis." % (i["from"], i["severity"].lower()),
                     "indicator_types": ["anomalous-activity"], "pattern": "[%s:value = '%s']" % (kind, v), "pattern_type": "stix",
                     "valid_from": now})
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objs}


def _cell(v: Any) -> Any:
    if isinstance(v, (list, dict)):
        v = "; ".join(x if isinstance(x, str) else x.get("value", "") for x in v)
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v                     # stop spreadsheets running captured text as a formula
    return v


CSV_SETS = ("findings", "indicators", "hosts", "conversations", "dns", "tls", "http")


def write_csv(r: dict, folder: str) -> List[str]:
    os.makedirs(folder, exist_ok=True)
    out = []
    for name in CSV_SETS:
        rows = r[name]
        if not rows:
            continue
        p = os.path.join(folder, name + ".csv")
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            keys = [k for k in rows[0] if k not in ("first_ts", "last_ts")]
            w.writerow(keys)
            w.writerows([_cell(x.get(k, "")) for k in keys] for x in rows)
        out.append(p)
    return out


# ---------------------------------------------------------------------------
# Built-in sample: one computer's bad afternoon
# ---------------------------------------------------------------------------

def _sum16(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Maker:
    """Writes small, valid captures. Used for the sample and by the tests."""

    def __init__(self, seed: int = 7):
        self.rng, self.pk, self.ident = random.Random(seed), [], 1

    def ip(self, ts: float, src: str, dst: str, proto: int, body: bytes, ttl: int = 64) -> None:
        s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
        self.ident = (self.ident + 1) & 0xFFFF
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.ident, 0x4000, ttl, proto, 0, s, d)
        h = h[:10] + struct.pack("!H", _sum16(h)) + h[12:]
        self.raw(ts, b"\x02\x00" + d + b"\x02\x00" + s + b"\x08\x00" + h + body)

    def raw(self, ts: float, frame: bytes) -> None:
        self.pk.append((ts, frame))

    def udp(self, ts, src, sp, dst, dp, data: bytes) -> None:
        u = struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
        ps = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + struct.pack("!BBH", 0, 17, len(u))
        self.ip(ts, src, dst, 17, u[:6] + struct.pack("!H", _sum16(ps + u) or 0xFFFF) + data)

    def tcp(self, ts, src, sp, dst, dp, seq, ack, flags, data: bytes = b"") -> None:
        h = struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 64240, 0, 0)
        ps = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + struct.pack("!BBH", 0, 6, 20 + len(data))
        self.ip(ts, src, dst, 6, h[:16] + struct.pack("!H", _sum16(ps + h + data)) + h[18:] + data)

    def talk(self, ts, c, s, port, msgs, rtt: float = .03, close: bool = True, mss: int = 1400) -> float:
        """A full TCP conversation. msgs is [(from_client, bytes), ...]. Returns the end time."""
        sp = self.rng.randint(49152, 65000)
        a, b = self.rng.getrandbits(32), self.rng.getrandbits(32)
        self.tcp(ts, c, sp, s, port, a, 0, SYN)
        self.tcp(ts + rtt, s, port, c, sp, b, a + 1, SYN | ACK)
        a, b, ts = a + 1, b + 1, ts + rtt + .0005
        self.tcp(ts, c, sp, s, port, a, b, ACK)
        for mine, data in msgs:
            ts += rtt
            for i in range(0, len(data), mss):
                part = data[i:i + mss]
                if mine:
                    self.tcp(ts, c, sp, s, port, a, b, ACK | 8, part)
                    a += len(part)
                else:
                    self.tcp(ts, s, port, c, sp, b, a, ACK | 8, part)
                    b += len(part)
                ts += .0004
        if close:
            self.tcp(ts + .01, c, sp, s, port, a, b, FIN | ACK)
            self.tcp(ts + .01 + rtt, s, port, c, sp, b, a + 1, FIN | ACK)
            self.tcp(ts + .011 + rtt, c, sp, s, port, a + 1, b + 1, ACK)
        return ts

    def dns(self, ts, c, name, answer: str = "", rcode: int = 0, qtype: int = 1, server: str = "10.20.30.1", port: int = 53) -> None:
        tid, sp = self.rng.getrandbits(16), self.rng.randint(49152, 65000)
        q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
        self.udp(ts, c, sp, server, port, struct.pack("!6H", tid, 0x100, 1, 0, 0, 0) + q)
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.ip_address(answer).packed if answer else b""
        self.udp(ts + .02, server, port, c, sp, struct.pack("!6H", tid, 0x8180 | rcode, 1, 1 if answer else 0, 0, 0) + q + rr)

    def write(self, path: str) -> str:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for ts, d in sorted(self.pk, key=lambda x: x[0]):
                f.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(d), len(d)) + d)
        return path


def client_hello(sni: str, pq: bool = False) -> bytes:
    """A browser-like TLS greeting."""
    def e(t, b):
        return struct.pack("!HH", t, len(b)) + b

    def lst(v, w=2):
        b = b"".join(struct.pack("!H", x) for x in v)
        return len(b).to_bytes(w, "big") + b
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    groups = ([4588] if pq else []) + [0x001D, 0x0017, 0x0018]
    share = struct.pack("!HH", 4588, 1216) + b"\x5a" * 1216 if pq else struct.pack("!HH", 0x1D, 32) + b"\x5a" * 32
    n = sni.encode()
    x = b"".join([e(0x0A0A, b""), e(0, struct.pack("!HBH", len(n) + 3, 0, len(n)) + n), e(23, b""), e(0xFF01, b"\0"), e(10, lst(groups)),
                  e(11, b"\x01\0"), e(35, b""), e(16, b"\0\x0c\x02h2\x08http/1.1"), e(5, b"\x01\0\0\0\0"),
                  e(13, lst([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])), e(18, b""),
                  e(51, struct.pack("!H", len(share)) + share), e(45, b"\x01\x01"), e(43, lst([0x0304, 0x0303], 1)), e(27, b"\x02\0\x02"),
                  e(0x4469, b"\0\x03\x02h2"), e(21, b"\0" * 20)])
    b = b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + lst([0x1A1A] + ciphers) + b"\x01\0" + struct.pack("!H", len(x)) + x
    hs = b"\x01" + len(b).to_bytes(3, "big") + b
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def server_hello(version: int = 0x0304, pq: bool = False) -> bytes:
    x = b""
    if version == 0x0304:
        x = b"\0\x2b\0\x02\x03\x04" + struct.pack("!HHHH", 51, 36, 4588 if pq else 0x1D, 32) + b"\x33" * 32
    b = struct.pack("!H", min(version, 0x0303)) + b"\x44" * 32 + b"\0" + struct.pack("!H", 0x1301 if version == 0x0304 else 0xC013) + b"\0" + struct.pack("!H", len(x)) + x
    hs = b"\x02" + len(b).to_bytes(3, "big") + b
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def ntlm_auth(user: str, domain: str, nt_len: int = 284) -> bytes:
    d, u = domain.encode("utf-16-le"), user.encode("utf-16-le")
    off = 72
    f = [(0, off), (nt_len, off + len(d) + len(u)), (len(d), off), (len(u), off + len(d)), (0, off), (0, off)]
    return (b"NTLMSSP\0\x03\0\0\0" + b"".join(struct.pack("<HHI", n, n, o) for n, o in f) + struct.pack("<I", 0x00088201) + b"\0" * 8
            + d + u + b"\x55" * nt_len)


def make_normal(m: Maker, t0: float, minutes: float = 10) -> None:
    """Everyday office traffic that should not raise alarms."""
    sites = [("www.example.com", "198.51.100.10"), ("mail.example.net", "198.51.100.25"), ("docs.example.org", "198.51.100.77"),
             ("news.example.com", "198.51.100.140"), ("cdn.example.net", "198.51.100.200")]
    for pc in range(20, 32):
        c, t = "10.20.30.%d" % pc, t0 + m.rng.uniform(0, 30)
        while t < t0 + minutes * 60:
            name, ip = m.rng.choice(sites)
            m.dns(t, c, name, ip)
            pq = pc % 2 == 0
            body = [(True, client_hello(name, pq)), (False, server_hello(pq=pq) + b"\x17\x03\x03\x04\x00" + bytes(1024))]
            for _ in range(m.rng.randint(1, 4)):
                body += [(True, b"\x17\x03\x03\x01\x00" + bytes(256)), (False, b"\x17\x03\x03\x10\x00" * 1 + bytes(m.rng.randint(800, 9000)))]
            m.talk(t + .05, c, ip, 443, body)
            t += m.rng.expovariate(1 / 28)


def make_demo(path: str) -> str:
    """The sample capture. Every address and name is reserved for documentation."""
    m = Maker()
    t0 = datetime(2026, 11, 10, 14, 0, tzinfo=timezone.utc).timestamp()
    make_normal(m, t0)
    v = "10.20.30.41"
    m.dns(t0 + 45, v, "invoice-portal.example", "203.0.113.66")
    exe = b"MZ" + bytes(62) + b"This program cannot be run in DOS mode (harmless sample data)." + b"PE\0\0" + b"sample" * 900
    m.talk(t0 + 45.1, v, "203.0.113.66", 80, [
        (True, b"GET /update/invoice_viewer.exe HTTP/1.1\r\nHost: invoice-portal.example\r\nUser-Agent: Mozilla/5.0 WindowsPowerShell/5.1\r\n\r\n"),
        (False, b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % len(exe) + exe)])
    m.dns(t0 + 60, v, "status-sync.example", "203.0.113.50")
    for i in range(17):
        m.talk(t0 + 61 + 30 * i + m.rng.uniform(-.6, .6), v, "203.0.113.50", 443, [
            (True, client_hello("status-sync.example")), (False, server_hello()), (True, b"\x17\x03\x03\0\x40" + bytes(64)), (False, b"\x17\x03\x03\0\x20" + bytes(32))])
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 636, 993, 1433, 3306, 3389, 5432, 5900, 5985, 8080, 8443]):
        ts, sp = t0 + 130 + i * .05, 50000 + i
        m.tcp(ts, v, sp, "10.20.30.5", port, 1000, 0, SYN)
        m.tcp(ts + .001, "10.20.30.5", port, v, sp, 5, 1001, SYN | ACK if port in (21, 389, 445) else RST | ACK)
    m.talk(t0 + 190, v, "10.20.30.5", 21, [(False, b"220 file server ready\r\n"), (True, b"USER backup_svc\r\n"), (False, b"331 Password required\r\n"),
                                          (True, b"PASS Sample-Only-1234\r\n"), (False, b"230 Logged in\r\n"), (True, b"RETR payroll.zip\r\n")])
    m.talk(t0 + 240, v, "203.0.113.90", 445, [(True, b"\0\0\0\x40\xfeSMB" + bytes(60)), (False, b"\0\0\0\x40\xfeSMB" + bytes(60)),
                                              (True, b"\0\0\x02\0\xfeSMB" + bytes(60) + ntlm_auth("j.rivera", "ACME"))])
    al = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(70):
        m.dns(t0 + 300 + i * 1.7 + m.rng.random(), v, "".join(m.rng.choice(al) for _ in range(52)) + ".c%d.files-sync.example" % (i % 4), qtype=16)
    m.udp(t0 + 20, "10.20.30.9", 40000, "10.20.30.2", 161, bytes.fromhex("302902010104067075626c6963a01c020412345678020100020100300e300c06082b060102010101000500"))
    return m.write(path)


# ---------------------------------------------------------------------------
# The app in your browser. It only ever listens on this computer.
# ---------------------------------------------------------------------------

HOME = """<header><div class=w><div class=top><b>%(tool)s</b><span>version %(ver)s</span></div>
<h1>What is happening in this capture?</h1><p>Drop in a pcap or pcapng file. You get the findings that matter, what each one means, and what to do next.</p></div></header>
<main class=w><div class=card style="margin-top:-16px;padding:22px">
<div id=drop tabindex=0 role=button aria-describedby=hint style="border:2px dashed var(--line);border-radius:10px;padding:44px 20px;text-align:center;cursor:pointer">
<strong style="font-size:20px" id=dt>Drop a capture file here</strong><p id=hint style="margin:6px 0 18px;color:var(--mut)">pcap, pcapng, or either one gzipped</p>
<span class="btn pri">Choose a file</span></div><input type=file id=file hidden accept=".pcap,.pcapng,.cap,.gz,.dmp">
<p style="margin:16px 0 0">New here? <button type=button id=demo>Try the sample capture</button></p>
<div id=msg role=status aria-live=polite style="margin-top:14px;font-weight:600"></div>
<details style="margin-top:16px"><summary style="cursor:pointer">Options</summary>
<p><label><input type=checkbox id=show> Show captured passwords in the report. Leave this off if anyone else will see it.</label></p>
<p style="margin-bottom:4px"><label for=wl>Watch list: bad addresses, domains, or JA3/JA4 fingerprints to look for, one per line</label></p>
<textarea id=wl rows=4 style="width:100%%;font:14px ui-monospace,Consolas,monospace;padding:9px;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--ink)" placeholder="203.0.113.50, seen in last month's incident"></textarea></details></div>
<div id=runs></div>
<h2>How to get a capture</h2><div class=card style="padding:6px 20px 14px"><p><b>With Wireshark:</b> pick your network, press the blue fin, wait a few minutes, press stop, then File &gt; Save.</p>
<p style="margin-bottom:0"><b>On Linux or Mac:</b> <code>sudo tcpdump -i any -w capture.pcap</code>, then Ctrl+C.</p></div>
<h2>Your data</h2><div class=card style="padding:6px 20px 14px"><p>Nothing leaves this computer. The capture is deleted as soon as it has been analyzed, and the results disappear when you close the app, so save the ones you want. Only capture networks you own or have permission to monitor.</p></div>
</main><footer class=w>Free and open source, by Security 360, LLC DBA NEATLABS\u2122. <a href="%(repo)s">Source code</a></footer>"""

HOME_JS = """
var T='__T__',$=function(i){return document.getElementById(i)},busy=false;
function runs(){fetch('/'+T+'/runs').then(function(r){return r.json()}).then(function(a){var h=$('runs');h.textContent='';if(!a.length)return;
var t=document.createElement('h2');t.textContent='Results from this session';h.appendChild(t);
a.forEach(function(x){var d=document.createElement('div');d.className='card';d.style.cssText='padding:14px 18px;margin-bottom:10px;display:flex;gap:10px 14px;flex-wrap:wrap;align-items:center';
var s=document.createElement('div');s.style.cssText='flex:1 1 260px;overflow-wrap:anywhere';var b=document.createElement('strong');b.textContent=x.file;var p=document.createElement('div');p.className=x.level;p.textContent=x.headline;s.appendChild(b);s.appendChild(p);d.appendChild(s);
[['Open report','report','btn pri'],['Save report','save','btn'],['CSV','csv','btn'],['JSON','json','btn'],['STIX','stix','btn']].forEach(function(l){var n=document.createElement('a');n.textContent=l[0];n.className=l[2];n.href='/'+T+'/'+x.id+'/'+l[1];d.appendChild(n)});
var q=document.createElement('button');q.type='button';q.textContent='Delete';q.onclick=function(){fetch('/'+T+'/'+x.id,{method:'DELETE',headers:{'X-Token':T}}).then(runs)};d.appendChild(q);h.appendChild(d)})})}
function send(body,name,size){if(busy)return;busy=true;var x=new XMLHttpRequest();x.open('POST','/'+T+'/analyze');x.setRequestHeader('X-Token',T);
x.setRequestHeader('X-Options',encodeURIComponent(JSON.stringify({name:name,show:$('show').checked,watch:$('wl').value.slice(0,6000)})));
$('msg').style.color='';$('msg').textContent='Reading '+name+'\\u2026';
x.upload.onload=function(){$('msg').textContent='Analyzing. Large captures can take a few minutes\\u2026'};
x.onload=function(){busy=false;var r;try{r=JSON.parse(x.responseText)}catch(e){r={error:'Something went wrong. Please try again.'}}
if(r.error){$('msg').style.color='var(--c)';$('msg').textContent=r.error;return}location.href='/'+T+'/'+r.id+'/report'};
x.onerror=function(){busy=false;$('msg').style.color='var(--c)';$('msg').textContent='The app has stopped. Start it again, then reload this page.'};x.send(body)}
function pick(f){if(f)send(f,f.name,f.size)}
var d=$('drop');d.onclick=function(){$('file').click()};d.onkeydown=function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();$('file').click()}};
$('file').onchange=function(){pick(this.files[0]);this.value=''};$('demo').onclick=function(){send('','sample')};
['dragover','dragenter'].forEach(function(n){document.addEventListener(n,function(e){e.preventDefault();d.style.borderColor='var(--acc)'})});
['dragleave','drop'].forEach(function(n){document.addEventListener(n,function(e){e.preventDefault();d.style.borderColor=''})});
document.addEventListener('drop',function(e){pick(e.dataTransfer.files[0])});window.addEventListener('pageshow',runs);
"""


def make_server(port: int = 0):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import quote, unquote
    import io
    import zipfile
    token = secrets.token_urlsafe(18)
    runs: Dict[str, dict] = {}
    lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        server_version, sys_version = "PCA", ""

        def log_message(self, *a):
            pass

        def _ok(self, need_header: bool = False) -> Optional[List[str]]:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            parts = self.path.split("?")[0].strip("/").split("/")
            if host not in ("127.0.0.1", "localhost") or not secrets.compare_digest(parts[0].encode(), token.encode()) or (
                    need_header and self.headers.get("X-Token") != token):
                self._send(403, b"Open the address shown in the window where you started the app.", "text/plain; charset=utf-8")
                return None
            return parts[1:]

        def _send(self, code: int, body: bytes, kind: str, name: str = "") -> None:
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Referrer-Policy", "no-referrer")):
                self.send_header(k, v)
            if name:
                self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(name))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, o: Any, code: int = 200) -> None:
            self._send(code, json.dumps(o).encode(), "application/json")

        def do_GET(self):
            p = self._ok()
            if p is None:
                return
            if not p or p == [""]:
                csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"
                body = _page(TOOL, HOME % {"tool": esc(TOOL), "ver": __version__, "repo": REPO}, csp, HOME_JS.replace("__T__", token))
                return self._send(200, body.encode(), "text/html; charset=utf-8")
            with lock:
                if p == ["runs"]:
                    return self._json([{"id": i, "file": r["capture"]["file"], "level": r["verdict"]["level"],
                                        "headline": r["verdict"]["headline"]} for i, r in reversed(list(runs.items()))])
                r = runs.get(p[0])
            if r is None or len(p) != 2:
                return self._send(404, b"Not found. The result may have been deleted.", "text/plain; charset=utf-8")
            stem = re.sub(r"[^\w.\-]+", "_", r["capture"]["file"])
            if p[1] == "report":
                nav = ("<span class=no-print><a href='/%s/'>Analyze another</a> &nbsp; <a href='/%s/%s/save'>Save report</a></span>" % (token, token, p[0]))
                return self._send(200, render_report(r, nav).encode(), "text/html; charset=utf-8")
            if p[1] == "save":
                return self._send(200, render_report(r).encode(), "text/html; charset=utf-8", stem + "_report.html")
            if p[1] == "json":
                return self._send(200, json.dumps(r, indent=2).encode(), "application/json", stem + ".json")
            if p[1] == "stix":
                return self._send(200, json.dumps(to_stix(r), indent=2).encode(), "application/json", stem + "_stix.json")
            if p[1] == "csv":
                buf = io.BytesIO()
                with tempfile.TemporaryDirectory() as t, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                    for f in write_csv(r, t):
                        z.write(f, os.path.basename(f))
                return self._send(200, buf.getvalue(), "application/zip", stem + "_csv.zip")
            self._send(404, b"Not found.", "text/plain; charset=utf-8")

        def do_DELETE(self):
            p = self._ok(True)
            if p is not None:
                with lock:
                    runs.pop(p[0] if p else "", None)
                self._json({})

        def do_POST(self):
            p = self._ok(True)
            if p is None:
                return
            fd, tmp = tempfile.mkstemp(suffix=".pcap")
            try:
                opt = json.loads(unquote(self.headers.get("X-Options", "%7B%7D")))
                left = int(self.headers.get("Content-Length") or 0)
                sample = opt.get("name") == "sample" and left == 0
                with os.fdopen(fd, "wb") as f:
                    while left > 0:
                        b = self.rfile.read(min(left, 1 << 20))
                        if not b:
                            return
                        f.write(b)
                        left -= len(b)
                if sample:
                    make_demo(tmp)
                wl = {}
                if opt.get("watch"):
                    fd2, wt = tempfile.mkstemp()
                    with os.fdopen(fd2, "w", encoding="utf-8") as f:
                        f.write(str(opt["watch"]))
                    wl = load_watchlist(wt)
                    os.unlink(wt)
                r = analyze(tmp, show_secrets=bool(opt.get("show")), watchlist=wl)
                r["capture"]["file"] = "sample capture" if sample else clean(os.path.basename(str(opt.get("name") or "capture")), 150)
                i = secrets.token_hex(6)
                with lock:
                    runs[i] = r
                self._json({"id": i})
            except CaptureError as x:
                self._json({"error": str(x)}, 400)
            except OSError as x:
                self._json({"error": "The file could not be saved for analysis: %s." % (x.strerror or "disk error")}, 500)
            except MemoryError:
                self._json({"error": "This capture is too large for this computer's memory. Split it in Wireshark and try one part."}, 500)
            except Exception as x:                                       # keep the app alive, and say so plainly
                self._json({"error": "This capture hit a bug in the analyzer (%s). Please report it at %s/issues." % (type(x).__name__, REPO)}, 500)
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.daemon_threads = True
    return srv, "http://127.0.0.1:%d/%s/" % (srv.server_address[1], token)


def run_app(port: int, browser: bool) -> int:
    try:
        srv, url = make_server(port)
    except OSError:
        print("Port %d is already in use. Leave out --port to pick a free one." % port, file=sys.stderr)
        return 1
    print("%s is running on this computer only.\n\n  %s\n\nPress Ctrl+C to stop." % (TOOL, url), flush=True)
    if browser:
        threading.Timer(.4, webbrowser.open, (url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        srv.server_close()
    return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def capture_live(iface: str, seconds: int) -> str:
    tool = shutil.which("dumpcap") or shutil.which("tcpdump")
    if not tool:
        raise CaptureError("Live capture needs Wireshark (dumpcap) or tcpdump installed.")
    fd, path = tempfile.mkstemp(suffix=".pcap", prefix="live_")
    os.close(fd)
    print("Capturing on %s for %d seconds. Press Ctrl+C to stop early." % (iface, seconds), file=sys.stderr)
    p = subprocess.Popen([tool, "-i", iface, "-w", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        p.wait(seconds)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        p.terminate()
    err = p.communicate()[1].decode("utf-8", "replace").strip()
    if not os.path.getsize(path):
        os.unlink(path)
        raise CaptureError("Live capture did not start. It usually needs administrator rights.\n" + (err.splitlines() or [""])[-1])
    return path


def print_summary(r: dict) -> None:
    c, v = r["capture"], r["verdict"]
    print("\n%s\n%s packets, %s, %s, %s\n" % (c["file"], format(c["packets"], ","), human(c["bytes"]), c["duration"], count(c["hosts"], "address", "addresses")))
    print("%s. %s\n" % (v["headline"].upper(), v["text"]))
    for f in r["findings"][:25]:
        print("  %-9s %s\n            %s\n            Wireshark: %s\n" % (f["severity"], f["title"], f["seen"], f["wireshark_filter"]))
    if len(r["findings"]) > 25:
        print("  ...and %d more in the report.\n" % (len(r["findings"]) - 25))
    for w in r["warnings"]:
        print("  Note: " + w)


def main(argv: Optional[List[str]] = None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="packet_capture_analyzer.py", description="Find what matters in a packet capture. Run with no file to open the app in your browser.",
                                 epilog="Example: python packet_capture_analyzer.py capture.pcap -r report.html")
    ap.add_argument("pcap", nargs="*", help="capture files to analyze (pcap, pcapng, or gzipped)")
    ap.add_argument("-r", "--report", metavar="FILE", help="where to write the HTML report (default: <capture>_report.html)")
    ap.add_argument("-j", "--json", action="store_true", help="print the full results as JSON and skip the HTML report")
    ap.add_argument("--csv", metavar="FOLDER", help="also write CSV files here")
    ap.add_argument("--stix", metavar="FILE", help="also write indicators as STIX 2.1")
    ap.add_argument("--watchlist", metavar="FILE", help="IPs, domains, JA3 or JA4 to look for, one per line")
    ap.add_argument("--internal", metavar="CIDR", action="append", default=[], help="treat this public range as your own network (repeatable)")
    ap.add_argument("--exfil-mb", type=float, default=10, metavar="N", help="flag one-sided uploads above this size (default 10)")
    ap.add_argument("--show-secrets", action="store_true", help="show captured passwords instead of hiding them")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit with code 2 if anything this serious is found")
    ap.add_argument("--live", metavar="INTERFACE", help="capture live first (needs dumpcap or tcpdump)")
    ap.add_argument("--seconds", type=int, default=60, help="how long to capture with --live (default 60)")
    ap.add_argument("-d", "--demo", action="store_true", help="analyze the built-in sample capture")
    ap.add_argument("-o", "--output-dir", default="", metavar="FOLDER", help="folder for the report when --report is not given")
    ap.add_argument("--no-report", action="store_true", help="skip the HTML report")
    ap.add_argument("-g", "--gui", action="store_true", help=argparse.SUPPRESS)  # v1 flag, now opens the browser app
    ap.add_argument("--open", action="store_true", help="open the report when it is ready")
    ap.add_argument("--port", type=int, default=0, help="port for the browser app")
    ap.add_argument("--no-browser", action="store_true", help="start the app without opening a browser")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    a = ap.parse_args(argv)
    if a.gui or not (a.pcap or a.demo or a.live):
        return run_app(a.port, not a.no_browser)
    files = list(a.pcap)
    if a.report and len(files) + a.demo + bool(a.live) > 1:
        ap.error("--report works with one capture at a time")
    try:
        for n in a.internal:
            _EXTRA_INTERNAL.append(ipaddress.ip_network(n, strict=False))
        zone.cache_clear()
        if a.output_dir:
            os.makedirs(a.output_dir, exist_ok=True)
        watch = load_watchlist(a.watchlist) if a.watchlist else {}
        if a.demo:
            files.append(make_demo(os.path.join(a.output_dir, "sample_capture.pcap")))
        if a.live:
            files.append(capture_live(a.live, a.seconds))
            print("Capture kept at %s. Delete it when you are done with it." % files[-1], file=sys.stderr)
    except (CaptureError, OSError, ValueError) as x:
        print("Error: %s" % x, file=sys.stderr)
        return 1
    worst, failed, results = 9, False, []
    for path in files:
        try:
            r = analyze(path, show_secrets=a.show_secrets, watchlist=watch, exfil_mb=a.exfil_mb)
        except (CaptureError, OSError) as x:
            print("Error: %s: %s" % (path, x.strerror if isinstance(x, OSError) and x.strerror else x), file=sys.stderr)
            failed = True
            continue
        worst = min([worst] + [SEV.index(f["severity"]) for f in r["findings"]])
        try:
            if a.json:
                results.append(r)
            else:
                print_summary(r)
            if a.report or not (a.json or a.no_report):
                out = a.report or os.path.join(a.output_dir, os.path.basename(path) + "_report.html")
                with open(out, "w", encoding="utf-8") as f:
                    f.write(render_report(r))
                print("\nReport: " + os.path.abspath(out), file=sys.stderr if a.json else sys.stdout)
                if a.open:
                    webbrowser.open("file://" + os.path.abspath(out))
            stem = re.sub(r"\.(pcapng|pcap|cap)?(\.gz)?$", "", os.path.basename(path))
            if a.csv:
                write_csv(r, os.path.join(a.csv, stem) if len(files) > 1 else a.csv)
            if a.stix:
                with open(a.stix if len(files) == 1 else stem + "_" + os.path.basename(a.stix), "w", encoding="utf-8") as f:
                    json.dump(to_stix(r), f, indent=2)
        except OSError as x:
            print("Error: could not write results: %s" % x, file=sys.stderr)
            failed = True
    if a.json:
        json.dump(results[0] if len(files) == 1 and results else results, sys.stdout, indent=2)
        print()
    if failed:
        return 1
    return 2 if a.fail_on and worst <= SEV.index(a.fail_on.upper()) else 0


if __name__ == "__main__":
    sys.exit(main())
