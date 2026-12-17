#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""
Inspect / diff Lenovo-Quectel SAR files (Qualcomm "VTNV" RF-NV containers).

Format (reverse engineered, semantics partly inferred):
  decrypted file = "VTNV" | u16 version | u16 node_count | zlib(stream)
  stream = node_count nodes, each:
      u16 type | i16 value | u16 0 | u16 id | u16 parent | u16 n   + payload
    type 1..30  index nodes, no payload; `value` is a key (-1 = wildcard)
                20 = technology (1 ~ WCDMA, 10 ~ LTE, 18 ~ NR5G; inferred)
                21 = band number;  22/23/24/25/27/30 = other, unknown keys
    type 2/3    table pool: type-3 `value` = table kind
    type 4      table instance: payload u16 kind | u16 len | u16 0 | data[len];
                `value` = instance number within its kind
    type 200    leaf of the index: n x 10-byte refs (u16 0x140, u16 4, u16 0,
                u16 kind, u16 instance) pointing at type-4 tables
Many tables hold u16 values in 0.1 dB(m) (e.g. 230 = 23.0 dBm max power,
followed by lower, presumably DPR/SAR-state limits).

Files can be given as paths (encrypted .bin) or as names/substrings of members
of sar_config_files.tar.gz (see --sar).
"""

import argparse
import collections
import os
import struct
import sys
import tarfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from quectel_sar import sar_decrypt, default_sar_source  # noqa: E402

KEY_NAMES = {20: "tech", 21: "band", 22: "k22", 23: "k23", 24: "k24", 25: "k25", 27: "k27", 30: "k30"}
TECH_NAMES = {1: "WCDMA", 10: "LTE", 18: "NR5G"}   # inferred from band sets


# --------------------------------------------------------------------------
# parsing
# --------------------------------------------------------------------------
def parse(dec: bytes):
    magic, ver, count = struct.unpack_from("<4sHH", dec)
    if magic != b"VTNV":
        raise ValueError("not a VTNV container")
    raw = zlib.decompress(dec[8:])
    p, nodes = 0, {}
    while p < len(raw):
        t, v, _, nid, par, n = struct.unpack_from("<HhHHHH", raw, p)
        p += 12
        node = dict(id=nid, type=t, value=v, parent=par, n=n, children=[])
        if t == 200:
            node["refs"] = [struct.unpack_from("<HHHHH", raw, p + 10 * i)[3:] for i in range(n)]
            p += 10 * n
        elif t == 4:
            kind, ln, _ = struct.unpack_from("<HHH", raw, p)
            p += 6
            node.update(kind=kind, data=raw[p:p + ln])
            p += ln
        nodes[nid] = node
        if par in nodes:
            nodes[par]["children"].append(nid)
    if len(nodes) != count:
        raise ValueError(f"parsed {len(nodes)} nodes, header says {count}")
    return nodes


def key_of(nodes, nid):
    k = []
    while nid:
        n = nodes[nid]
        if n["type"] in KEY_NAMES:
            k.append((KEY_NAMES[n["type"]], n["value"]))
        nid = n["parent"]
    return tuple(reversed(k))


class Container:
    def __init__(self, dec, label):
        self.label = label
        self.nodes = parse(dec)
        self.tables = {(n["kind"], n["value"]): n["data"]
                       for n in self.nodes.values() if n["type"] == 4}
        self.index = {}
        for n in self.nodes.values():
            if n["type"] == 200:
                self.index[key_of(self.nodes, n["id"])] = tuple(sorted(
                    (kind, self.tables[(kind, inst)]) for kind, inst in n["refs"]))


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def fmt_key(k):
    parts = []
    for a, b in k:
        if b == -1:
            continue
        if a == "tech":
            b = TECH_NAMES.get(b, b)
        parts.append(f"{a}={b}")
    return " ".join(parts) or "(all wildcards)"


def u16s(data, lo=0, hi=None):
    hi = len(data) if hi is None else hi
    lo &= ~1
    return [struct.unpack_from("<H", data, i)[0] for i in range(lo, min(hi, len(data) - 1), 2)]


def match(k, tech=None, band=None):
    d = dict(k)
    if tech is not None and TECH_NAMES.get(d.get("tech"), d.get("tech")) not in (tech, _int(tech)):
        return False
    return band is None or d.get("band") == band


def _int(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return s


class Source:
    def __init__(self, sar):
        self.sar = sar
        self.tar = tarfile.open(sar) if sar and os.path.isfile(sar) else None

    def load(self, spec):
        if os.path.isfile(spec) and not spec.endswith((".tar.gz", ".tgz")):
            with open(spec, "rb") as f:
                return Container(sar_decrypt(f.read()), spec)
        if self.sar and os.path.isdir(self.sar) and os.path.isfile(os.path.join(self.sar, spec)):
            return self.load(os.path.join(self.sar, spec))
        if not self.tar:
            raise SystemExit(f"{spec}: not a file and no --sar tarball")
        names = [n for n in self.tar.getnames() if n.endswith(".bin") and spec in n]
        exact = [n for n in names if os.path.basename(n) == os.path.basename(spec)]
        names = exact or names
        if len(names) != 1:
            raise SystemExit(f"{spec}: {'no' if not names else len(names)} matching tar members"
                             + ("".join("\n  " + n for n in names[:20]) if names else ""))
        return Container(sar_decrypt(self.tar.extractfile(names[0]).read()), names[0])


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def cmd_info(c: Container):
    print(c.label)
    print(f"  nodes {len(c.nodes)}, tables {len(c.tables)}, index entries {len(c.index)}")
    techs = collections.defaultdict(set)
    for k in c.index:
        d = dict(k)
        techs[TECH_NAMES.get(d.get("tech"), d.get("tech"))].add(d.get("band"))
    for t, bands in sorted(techs.items(), key=str):
        print(f"  tech {t}: bands {sorted(b for b in bands if b is not None)}")
    kinds = collections.Counter(k for k, _ in c.tables)
    sizes = {k: len(d) for (k, _), d in c.tables.items()}
    print("  table kinds (kind: instances x bytes):")
    print("   ", ", ".join(f"{k}: {n}x{sizes[k]}" for k, n in sorted(kinds.items())))


def cmd_dump(c: Container, tech, band, maxvals):
    print(c.label)
    for k in sorted(c.index):
        if not match(k, tech, band):
            continue
        print(f"[{fmt_key(k)}]")
        for kind, data in c.index[k]:
            vals = u16s(data)
            more = f" ... ({len(vals)} u16)" if len(vals) > maxvals else ""
            print(f"   kind {kind:4d} len {len(data):4d}: {vals[:maxvals]}{more}")


def cmd_diff(a: Container, b: Container, tech, band, context):
    print(f"--- {a.label}\n+++ {b.label}")
    print(f"tables {len(a.tables)} -> {len(b.tables)}, index entries {len(a.index)} -> {len(b.index)}")
    ka = collections.Counter(k for k, _ in a.tables)
    kb = collections.Counter(k for k, _ in b.tables)
    for k in sorted(set(ka) | set(kb)):
        if ka[k] != kb[k]:
            print(f"  table kind {k}: {ka[k]} -> {kb[k]} instances")

    keys = [k for k in set(a.index) | set(b.index) if match(k, tech, band)]
    added = sorted(k for k in keys if k not in a.index)
    removed = sorted(k for k in keys if k not in b.index)
    changed = sorted(k for k in keys if k in a.index and k in b.index and a.index[k] != b.index[k])
    print(f"index: +{len(added)} -{len(removed)} ~{len(changed)}")

    for k in removed:
        print(f"\n- [{fmt_key(k)}] kinds {[kind for kind, _ in a.index[k]]}")
    for k in added:
        print(f"\n+ [{fmt_key(k)}] kinds {[kind for kind, _ in b.index[k]]}")
    for k in changed:
        print(f"\n~ [{fmt_key(k)}]")
        A = collections.Counter(a.index[k])
        B = collections.Counter(b.index[k])
        old, new = list((A - B).elements()), list((B - A).elements())
        for kind, d in old:
            peer = next((e for kk, e in new if kk == kind and len(e) == len(d)), None)
            if peer is None:
                print(f"   kind {kind}: table removed/resized (len {len(d)})")
                continue
            new.remove((kind, peer))
            idx = [i for i in range(len(d)) if d[i] != peer[i]]
            print(f"   kind {kind} len {len(d)}: {len(idx)} byte(s) differ at {idx[:12]}"
                  + (" ..." if len(idx) > 12 else ""))
            if context and len(idx) <= 16:
                lo, hi = max(0, idx[0] - 2 * context), idx[-1] + 2 * context + 2
                print(f"     old u16 @{lo & ~1}: {u16s(d, lo, hi)}")
                print(f"     new u16 @{lo & ~1}: {u16s(peer, lo, hi)}")
        for kind, e in new:
            print(f"   kind {kind}: table added (len {len(e)})")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 epilog=__doc__.split("\n\n", 1)[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sar", default=default_sar_source(),
                    help="sar_config_files.tar.gz or directory (default: autodetect)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info", help="summary of a file")
    p.add_argument("file")
    for name in ("dump", "diff"):
        p = sub.add_parser(name, help={"dump": "print index entries and their tables",
                                       "diff": "compare two files (index-aware)"}[name])
        p.add_argument("file", nargs=1 if name == "dump" else 2)
        p.add_argument("--tech", help="filter: WCDMA / LTE / NR5G or number")
        p.add_argument("--band", type=int, help="filter: band number")
        if name == "dump":
            p.add_argument("--max", type=int, default=24, help="max u16 values per table")
        else:
            p.add_argument("--context", type=int, default=4, help="u16 values of context")
    a = ap.parse_args()

    src = Source(a.sar)
    if a.cmd == "info":
        cmd_info(src.load(a.file))
    elif a.cmd == "dump":
        cmd_dump(src.load(a.file[0]), a.tech, a.band, a.max)
    else:
        cmd_diff(src.load(a.file[0]), src.load(a.file[1]), a.tech, a.band, a.context)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        pass
