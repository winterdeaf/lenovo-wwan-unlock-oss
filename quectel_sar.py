#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""
Clean-room re-implementation of what Lenovo's DPR_Fcc_unlock_service /
configservice_lenovo (+ libmbimtools.so) do for the Quectel EM160R-GL
(PCI 1eac:100d) and RM520N-GL (PCI 1eac:1007) in Lenovo ThinkPads.

Only the Python standard library is needed.

What Lenovo's blobs actually do for these modems
------------------------------------------------
FCC unlock (DPR_Fcc_unlock_service -> libmbimtools.so:mbim_fcc_ops):
  * check SMBIOS type-11 OEM string "KHOIHGIUCCHHII" (Lenovo gate only)
  * refuse if the SIM's MCC is a US one (policy only)
  * Quectel MBIM service 11223344-5566-7788-99aa-bbccddeeff11, CID 1, SET u32 1
    == `mbimcli -p -d DEV --quectel-set-radio-state=on`
    == what ModemManager's stock Quectel fcc-unlock script ("2c7c") does.

SAR / DPR (configservice_lenovo -> libmbimtools.so:mbim_sar_ops.set_sar_value),
run once at boot, then exits:
  for each SAR file (one per RF-NV item: 29619 for both modules,
                     plus 30007 (5G NR) for the RM520N-GL):
    blob = RSA-public-decrypt(file)            # key is embedded in libmbimtools
    if QMBE CID 0x16 (EFS MD5 of NV item) == md5(blob): skip
    QMBE CID 0x15 SET be16 0x0012              # "SAR write enable"
    for 1 KiB chunk in blob:                   # Qualcomm DIAG over MBIM
        QMBE CID 0x19 SET hdlc(DIAG 4B 0B 24 00 | FTM RFNV write 0x278 ...)
    QMBE CID 0x15 SET be16 0x0022              # "SAR write disable"
    verify MD5 again
  if anything was written:
    AT over MBIM (QDU svc, CID 8): at+qsar=2,1  # enable DPR (GPIO-driven) mode
    QMBE CID 0x17 SET be16 0x0011              # commit -> modem resets
The "dynamic" part of DPR is done by the modem firmware itself (it follows the
platform's DPR/proximity GPIO); the host only has to install the tables once.

QMBE service UUID: 2d0c12c9-0e6a-495a-915c-8d174fe5d63c
"""

import argparse
import base64
import errno
import glob
import hashlib
import io
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import time

# --------------------------------------------------------------------------
# SAR file decryption (RSA-2048 "public decrypt", PKCS#1 v1.5 type 1 blocks)
# --------------------------------------------------------------------------
_PUBKEY_B64 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAy8Dbv8prpJ/0kKhlGeJY"
    "ozo2t60EG8L0561g13R29LvMR5hyvGZlGJpmn65+A4xHXInJYiPuKzrKUnApeLZ+"
    "vw1HocOAZtWK0z3r26uA8kQYOKX9Qt/DbCdvsF9wF8gRK0ptx9M6R13NvBxvVQAp"
    "fc9jB9nTzphOgM4JiEYvlV8FLhg9yZovMYd6Wwf3aoXK891VQxTr/kQYoq1Yp+68"
    "i6T4nNq7NWC+UNVjQHxNQMQMzU6lWCX8zyg3yH88OAQkUXIXKfQ+NkvYQ1cxaMoV"
    "PpY72+eVthKzpMeyHkBn7ciumk5qgLTEJAfWZpe4f4eFZj/Rc8Y8Jj2IS5kVPjUy"
    "wQIDAQAB")


def _rsa_pubkey():
    der = base64.b64decode(_PUBKEY_B64)

    def tlv(b, i):
        t, l = b[i], b[i + 1]
        i += 2
        if l & 0x80:
            n = l & 0x7F
            l = int.from_bytes(b[i:i + n], "big")
            i += n
        return t, b[i:i + l], i + l

    _, spki, _ = tlv(der, 0)
    _, _, j = tlv(spki, 0)          # AlgorithmIdentifier
    _, bits, _ = tlv(spki, j)       # BIT STRING
    _, seq, _ = tlv(bits[1:], 0)    # RSAPublicKey
    _, n, k = tlv(seq, 0)
    _, e, _ = tlv(seq, k)
    return int.from_bytes(n, "big"), int.from_bytes(e, "big")


def sar_decrypt(blob: bytes) -> bytes:
    n, e = _rsa_pubkey()
    k = (n.bit_length() + 7) // 8
    if len(blob) % k:
        raise ValueError(f"encrypted SAR file size {len(blob)} is not a multiple of {k}")
    out = bytearray()
    for i in range(0, len(blob), k):
        m = pow(int.from_bytes(blob[i:i + k], "big"), e, n).to_bytes(k, "big")
        if m[:2] != b"\x00\x01":
            raise ValueError(f"bad PKCS#1 padding in block {i // k}")
        out += m[m.index(b"\x00", 2) + 1:]
    return bytes(out)


# --------------------------------------------------------------------------
# Qualcomm DIAG framing (CRC-16/X-25 + async HDLC), as used in libmbimtools
# --------------------------------------------------------------------------
def crc16_x25(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def hdlc_encode(payload: bytes) -> bytes:
    raw = payload + struct.pack("<H", crc16_x25(payload))
    out = bytearray()
    for b in raw:
        if b in (0x7E, 0x7D):
            out += bytes((0x7D, b ^ 0x20))
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


def hdlc_decode(frame: bytes) -> bytes:
    frame = frame.lstrip(b"\x7e").split(b"\x7e")[0]
    out = bytearray()
    it = iter(frame)
    for b in it:
        out.append(next(it) ^ 0x20 if b == 0x7D else b)
    if len(out) < 2:
        raise ValueError("short DIAG frame")
    body, crc = bytes(out[:-2]), struct.unpack("<H", out[-2:])[0]
    if crc16_x25(body) != crc:
        raise ValueError("DIAG frame CRC mismatch")
    return body


DIAG_SUBSYS_CMD = 0x4B
DIAG_SUBSYS_FTM = 0x0B
FTM_RF_CMD = 0x0024        # subsystem command code used by Lenovo/Quectel
FTM_RFNV_WRITE = 0x0278    # 632
CHUNK = 1024


def diag_rfnv_write_packet(nv: int, offset: int, chunk: bytes) -> bytes:
    # 4B 0B | 24 00 | 78 02 | 00 00 | 00 00 | nv(le16) | len(le16) | append(u8) | data
    return struct.pack("<BBHHHHHHB", DIAG_SUBSYS_CMD, DIAG_SUBSYS_FTM, FTM_RF_CMD,
                       FTM_RFNV_WRITE, 0, 0, nv, len(chunk), 1 if offset else 0) + chunk


# --------------------------------------------------------------------------
# Minimal MBIM client (direct char device or via libmbim's mbim-proxy)
# --------------------------------------------------------------------------
MBIM_OPEN_MSG, MBIM_CLOSE_MSG, MBIM_COMMAND_MSG = 1, 2, 3
MBIM_OPEN_DONE, MBIM_CLOSE_DONE, MBIM_COMMAND_DONE = 0x80000001, 0x80000002, 0x80000003
MBIM_FUNCTION_ERROR_MSG, MBIM_INDICATE_STATUS_MSG = 0x80000004, 0x80000007
QUERY, SET = 0, 1
STATUS_SUCCESS, STATUS_BUSY = 0, 1

UUID_PROXY = "838cf7fb-8d0d-4d7f-871e-d71dbefbb39b"
UUID_QUECTEL = "11223344-5566-7788-99aa-bbccddeeff11"
UUID_QMBE = "2d0c12c9-0e6a-495a-915c-8d174fe5d63c"
UUID_QDU = "6427015f-579d-48f5-8c54-f43ed1e76f83"

MAX_CTRL = 4096


class MbimError(Exception):
    pass


class MbimTimeout(MbimError):
    pass


def _uuid(s):
    return bytes.fromhex(s.replace("-", ""))


def _find_mbim_proxy():
    for p in ("/usr/libexec/mbim-proxy", "/usr/lib/libmbim/mbim-proxy",
              "/usr/lib/x86_64-linux-gnu/libmbim/mbim-proxy", "/usr/lib64/libmbim/mbim-proxy",
              shutil.which("mbim-proxy") or ""):
        if p and os.access(p, os.X_OK):
            return p
    return None


class Mbim:
    def __init__(self, device, use_proxy=True, verbose=False):
        self.device = device
        self.verbose = verbose
        self.tid = 0
        self.buf = bytearray()
        self.sock = None
        self.fd = None
        if use_proxy:
            self.sock = self._proxy_connect()
            self._proxy_configure(device)
        else:
            self.fd = os.open(device, os.O_RDWR | os.O_NONBLOCK)
        self._open()

    # -- transport --------------------------------------------------------
    def _proxy_connect(self):
        for attempt in range(2):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.connect(b"\0mbim-proxy")
                return s
            except OSError:
                s.close()
                proxy = _find_mbim_proxy()
                if attempt or not proxy:
                    raise MbimError("cannot reach mbim-proxy (is ModemManager running? "
                                    "or use --no-proxy with ModemManager stopped)")
                subprocess.Popen([proxy], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
                time.sleep(1)

    def _write(self, data):
        if self.verbose:
            print(f"  >> {data.hex()}", file=sys.stderr)
        if self.sock:
            self.sock.sendall(data)
        else:
            os.write(self.fd, data)

    def _fill(self, deadline):
        src = self.sock if self.sock else self.fd
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([src], [], [], left)[0]:
            raise MbimTimeout("timeout waiting for MBIM response")
        chunk = self.sock.recv(65536) if self.sock else os.read(self.fd, 65536)
        if not chunk:
            raise MbimError("MBIM channel closed")
        self.buf += chunk

    def _next_msg(self, deadline):
        while True:
            if len(self.buf) >= 12:
                mtype, mlen, tid = struct.unpack_from("<III", self.buf)
                if len(self.buf) >= mlen:
                    msg = bytes(self.buf[:mlen])
                    del self.buf[:mlen]
                    if self.verbose:
                        print(f"  << {msg.hex()}", file=sys.stderr)
                    return mtype, tid, msg
            self._fill(deadline)

    def _wait(self, tid, want, timeout):
        deadline = time.monotonic() + timeout
        frags, total = {}, None
        while True:
            mtype, rtid, msg = self._next_msg(deadline)
            if rtid != tid or mtype == MBIM_INDICATE_STATUS_MSG:
                continue
            if mtype == MBIM_FUNCTION_ERROR_MSG:
                raise MbimError(f"MBIM function error {struct.unpack_from('<I', msg, 12)[0]}")
            if mtype != want:
                continue
            if want != MBIM_COMMAND_DONE:
                return msg
            total, cur = struct.unpack_from("<II", msg, 12)
            frags[cur] = msg
            if len(frags) == total:
                full = frags[0] + b"".join(frags[i][20:] for i in range(1, total))
                return full

    def _next_tid(self):
        self.tid = self.tid + 1 if self.tid < 0xFFFFFFF0 else 1
        return self.tid

    # -- MBIM ---------------------------------------------------------------
    def _open(self):
        tid = self._next_tid()
        self._write(struct.pack("<IIII", MBIM_OPEN_MSG, 16, tid, MAX_CTRL))
        msg = self._wait(tid, MBIM_OPEN_DONE, 10)
        st = struct.unpack_from("<I", msg, 12)[0]
        if st:
            raise MbimError(f"MBIM open failed, status {st}")

    def close(self):
        try:
            if self.fd is not None:
                tid = self._next_tid()
                self._write(struct.pack("<III", MBIM_CLOSE_MSG, 12, tid))
                self._wait(tid, MBIM_CLOSE_DONE, 3)
        except MbimError:
            pass
        finally:
            if self.sock:
                self.sock.close()
            if self.fd is not None:
                os.close(self.fd)

    def command(self, uuid, cid, ctype, data=b"", timeout=10):
        tid = self._next_tid()
        hdr = struct.pack("<IIIII", MBIM_COMMAND_MSG, 0x30 + len(data), tid, 1, 0)
        self._write(hdr + _uuid(uuid) + struct.pack("<III", cid, ctype, len(data)) + data)
        msg = self._wait(tid, MBIM_COMMAND_DONE, timeout)
        status, ilen = struct.unpack_from("<II", msg, 0x28)
        return status, msg[0x30:0x30 + ilen]

    def _proxy_configure(self, device):
        path = device.encode("utf-16-le")
        pad = b"\0" * (-len(path) % 4)
        payload = struct.pack("<III", 12, len(path), 15) + path + pad
        # the proxy uses its own TID space, any value works
        st, _ = self.command(UUID_PROXY, 1, SET, payload)
        if st:
            raise MbimError(f"mbim-proxy configuration failed, status {st}")


# --------------------------------------------------------------------------
# Quectel / Lenovo operations
# --------------------------------------------------------------------------
class QuectelSar:
    def __init__(self, mbim: Mbim, log=print):
        self.m = mbim
        self.log = log

    def _ok(self, what, st):
        if st != STATUS_SUCCESS:
            raise MbimError(f"{what}: MBIM status {st}")

    # FCC unlock (identical to `mbimcli --quectel-set-radio-state=on`)
    def radio_on(self):
        st, _ = self.m.command(UUID_QUECTEL, 1, SET, struct.pack("<I", 1))
        self._ok("quectel radio on", st)

    def at(self, cmd: str, timeout=10) -> str:
        st, info = self.m.command(UUID_QDU, 8, SET, b"\0\0\0\0" + cmd.encode(), timeout)
        self._ok(f"AT {cmd}", st)
        return info[4:].split(b"\0")[0].decode(errors="replace")

    def efs_md5(self, nv: int) -> bytes:
        st, info = self.m.command(UUID_QMBE, 0x16, SET, struct.pack(">I", nv))
        self._ok(f"EFS md5 nv {nv}", st)
        if len(info) != 16:
            raise MbimError(f"EFS md5 nv {nv}: unexpected length {len(info)}")
        return info

    def sar_write_enable(self, on: bool):
        st, _ = self.m.command(UUID_QMBE, 0x15, SET, struct.pack(">H", 0x12 if on else 0x22))
        self._ok("SAR write enable" if on else "SAR write disable", st)

    def write_nv(self, nv: int, blob: bytes):
        off = 0
        while off < len(blob):
            chunk = blob[off:off + CHUNK]
            frame = hdlc_encode(diag_rfnv_write_packet(nv, off, chunk))
            for attempt in range(4):
                st, info = self.m.command(UUID_QMBE, 0x19, SET, frame)
                if st != STATUS_BUSY:
                    break
                time.sleep(0.2)
            self._ok(f"DIAG RFNV write nv {nv} @ {off}", st)
            try:
                rsp = hdlc_decode(info) if info else b""
            except ValueError as e:
                rsp = b""
                self.log(f"  warning: nv {nv} @ {off}: {e}")
            if rsp[:1] in (b"\x13", b"\x14", b"\x15"):
                raise MbimError(f"DIAG rejected nv {nv} @ {off}: {rsp.hex()}")
            if rsp and rsp[:6] != bytes.fromhex("4b0b24007802"):
                self.log(f"  warning: unexpected DIAG response {rsp[:16].hex()}")
            off += len(chunk)

    def commit(self):
        # Modem resets on commit; Lenovo treats a timeout here as success.
        try:
            st, _ = self.m.command(UUID_QMBE, 0x17, SET, struct.pack(">H", 0x11), timeout=3)
            self._ok("SAR commit", st)
        except MbimTimeout:
            pass

    def apply(self, items, dry_run=False, force_dpr=False, commit=True):
        """items: list of (nv, decrypted_blob, label). Returns True if anything was written."""
        changed = False
        for nv, blob, label in items:
            want = hashlib.md5(blob).digest()
            have = self.efs_md5(nv)
            self.log(f"nv {nv}: modem {have.hex()}  file {want.hex()}  ({label})")
            if have == want:
                self.log(f"nv {nv}: up to date")
                continue
            if dry_run:
                self.log(f"nv {nv}: would write {len(blob)} bytes")
                continue
            self.log(f"nv {nv}: writing {len(blob)} bytes ...")
            self.sar_write_enable(True)
            try:
                self.write_nv(nv, blob)
            finally:
                self.sar_write_enable(False)
            have = self.efs_md5(nv)
            if have != want:
                raise MbimError(f"nv {nv}: verify failed, modem md5 now {have.hex()}")
            self.log(f"nv {nv}: written and verified")
            changed = True
        if dry_run:
            return changed
        if changed or force_dpr:
            rsp = self.at("at+qsar=2,1")
            self.log(f"at+qsar=2,1 -> {rsp.strip()!r}")
            if "OK" not in rsp:
                self.log("warning: enabling DPR mode did not return OK")
        if changed and commit:
            time.sleep(2)
            self.log("committing (modem will reset) ...")
            self.commit()
        return changed


# --------------------------------------------------------------------------
# SAR file selection (mirrors configservice_lenovo's per-product tables)
# --------------------------------------------------------------------------
NV_IDS = (29619, 30007)
MODULE_TAGS = {"1eac:1007": "RM520NGL", "1eac:100d": "EM160RGL"}


def _read(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except OSError:
        return ""


def machine_info():
    cpu = ""
    for line in _read("/proc/cpuinfo").splitlines():
        if line.startswith("vendor_id"):
            cpu = "AMD" if "AMD" in line else "Intel" if "Intel" in line else ""
            break
    return {
        "mtm": _read("/sys/class/dmi/id/product_name")[:4],
        "product": _read("/sys/class/dmi/id/product_version"),
        "cpu": cpu,
    }


def detect_module():
    for d in glob.glob("/sys/bus/pci/devices/*"):
        vid, did = _read(f"{d}/vendor")[2:], _read(f"{d}/device")[2:]
        key = f"{vid}:{did}"
        if key in MODULE_TAGS:
            return key
    return None


class SarStore:
    """SAR files either from a directory or straight from sar_config_files.tar.gz."""

    def __init__(self, source):
        self.source = source
        if os.path.isdir(source):
            self.names = sorted(os.path.relpath(p, source)
                                for p in glob.glob(os.path.join(source, "**", "*.bin"), recursive=True))
            self.tar = None
        else:
            self.tar = tarfile.open(source)
            self.names = sorted(m.name for m in self.tar.getmembers() if m.name.endswith(".bin"))

    def read(self, name):
        if self.tar:
            return self.tar.extractfile(name).read()
        with open(os.path.join(self.source, name), "rb") as f:
            return f.read()


_NAME_RE = re.compile(r"(?:Linux_)?(\d{4})__([A-Z0-9]+)__(.+?)__(.+?)_+(\d{5})\.bin$")


def nv_of(name):
    m = re.search(r"_(\d{5})\.bin$", name)
    return int(m.group(1)) if m and int(m.group(1)) in NV_IDS else None


def select_files(store, module_tag, info):
    norm = lambda s: re.sub(r"[\s_]+", "-", s.strip()).lower()
    by_mtm, by_product = {}, {}
    for name in store.names:
        m = _NAME_RE.search(os.path.basename(name))
        if not m or m.group(2) != module_tag:
            continue
        date, _, product, variant, nv = m.groups()
        key = (date, product, variant, os.path.dirname(name))
        if info["mtm"] and variant.upper() == info["mtm"].upper():
            by_mtm.setdefault(key, []).append(name)
        elif (info["product"] and norm(product) == norm(info["product"])
              and variant.lower() == info["cpu"].lower()):
            by_product.setdefault(key, []).append(name)
    pool = by_mtm or by_product
    if not pool:
        return [], []
    best = max(pool)                      # newest date prefix wins
    return sorted(pool[best], key=lambda n: nv_of(n) or 0), sorted(pool)


def default_sar_source():
    here = os.path.dirname(os.path.abspath(__file__))
    for p in ("/opt/fcc_lenovo/sar_config_files",
              os.path.join(here, "..", "sar_config_files.tar.gz"),
              os.path.join(here, "sar_config_files.tar.gz")):
        if os.path.exists(p):
            return os.path.normpath(p)
    return None


def find_mbim_device():
    for t in sorted(glob.glob("/sys/class/wwan/*/type")):
        if _read(t) == "MBIM":
            return "/dev/" + os.path.basename(os.path.dirname(t))
    for p in sorted(glob.glob("/dev/wwan*mbim*")) + sorted(glob.glob("/dev/cdc-wdm*")):
        return p
    return None


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-d", "--device", help="MBIM control port (default: autodetect)")
    ap.add_argument("--no-proxy", action="store_true",
                    help="open the device directly (ModemManager must not be using it)")
    ap.add_argument("-v", "--verbose", action="store_true", help="hexdump MBIM traffic")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("decrypt", help="decrypt a Lenovo SAR .bin file (offline)")
    p.add_argument("file")
    p.add_argument("out", nargs="?")

    def add_sel(p):
        p.add_argument("--sar", help="SAR dir or sar_config_files.tar.gz")
        p.add_argument("--files", nargs="+", metavar="NAME",
                       help="explicit SAR file names (relative to --sar); NV id from name")
        p.add_argument("--mtm", help="override machine type, e.g. 21QC")
        p.add_argument("--product", help='override product, e.g. "ThinkPad T14 Gen 6"')
        p.add_argument("--cpu", choices=("Intel", "AMD"), help="override CPU vendor")
        p.add_argument("--module", choices=sorted(MODULE_TAGS), help="override modem PCI id")

    add_sel(sub.add_parser("list", help="show which SAR files apply to this machine (offline)"))
    sub.add_parser("fcc-unlock", help="Quectel radio on (same as ModemManager's script)")
    p = sub.add_parser("at", help="send an AT command over MBIM")
    p.add_argument("command")
    p = sub.add_parser("status", help="compare modem NV MD5s with the SAR files (read-only)")
    add_sel(p)
    p = sub.add_parser("apply", help="write SAR tables if they differ, enable DPR, reset modem")
    add_sel(p)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force-dpr", action="store_true",
                   help="send at+qsar=2,1 even if the tables were already up to date")
    p.add_argument("--no-commit", action="store_true", help="don't reset the modem afterwards")
    a = ap.parse_args()

    if a.cmd == "decrypt":
        with open(a.file, "rb") as f:
            data = sar_decrypt(f.read())
        if a.out:
            with open(a.out, "wb") as f:
                f.write(data)
        else:
            print(f"{len(data)} bytes, md5 {hashlib.md5(data).hexdigest()}, head {data[:16].hex()}")
        return 0

    items = None
    if a.cmd in ("list", "status", "apply"):
        src = a.sar or default_sar_source()
        if not src:
            ap.error("no SAR files found, use --sar")
        store = SarStore(src)
        if a.files:
            chosen, all_cands = a.files, []
        else:
            module = a.module or detect_module()
            if not module:
                ap.error("no supported Quectel modem found, use --module")
            info = machine_info()
            for k in ("mtm", "product", "cpu"):
                if getattr(a, k):
                    info[k] = getattr(a, k)
            print(f"module {module} ({MODULE_TAGS[module]}), machine {info}")
            chosen, all_cands = select_files(store, MODULE_TAGS[module], info)
            if len(all_cands) > 1:
                print("candidate sets (newest is used):")
                for c in all_cands:
                    print("   ", c)
        if not chosen:
            print("no SAR files for this machine (use --files / --mtm / --product)")
            return 1
        items = []
        for name in chosen:
            nv = nv_of(name)
            if nv is None:
                print(f"cannot determine NV id from {name!r}")
                return 1
            items.append((nv, sar_decrypt(store.read(name)), name))
        for nv, blob, name in items:
            print(f"  nv {nv}: {name}  ({len(blob)} bytes, md5 {hashlib.md5(blob).hexdigest()})")
        if a.cmd == "list":
            return 0

    dev = a.device or find_mbim_device()
    if not dev:
        ap.error("no MBIM device found, use -d")
    m = Mbim(dev, use_proxy=not a.no_proxy, verbose=a.verbose)
    try:
        q = QuectelSar(m)
        if a.cmd == "fcc-unlock":
            q.radio_on()
            print("radio on")
        elif a.cmd == "at":
            print(q.at(a.command))
        elif a.cmd == "status":
            for nv, blob, name in items:
                have, want = q.efs_md5(nv), hashlib.md5(blob).digest()
                print(f"nv {nv}: {'OK      ' if have == want else 'DIFFERS '} modem {have.hex()}")
        elif a.cmd == "apply":
            q.apply(items, dry_run=a.dry_run, force_dpr=a.force_dpr, commit=not a.no_commit)
    finally:
        m.close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (MbimError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
