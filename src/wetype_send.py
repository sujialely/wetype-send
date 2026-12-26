#!/usr/bin/env python3
"""
WeType (微信输入法) Cross-Device Sender — Text, Image & Native LAN/WAN/Relay File Transfer.
- Text / Image: delegates to `wxc` (cloud / COS channel, any network).
- File: implements native WeType control signaling (cmd 77 invite + cmd 75 peer/dispatch poll)
  using the shared `wxc` identity, then bridges directly into official WeType's `flurry.dll`
  (`FlurryWXP2P` / `WXP2PTransfer.dll`) for native LAN + WAN P2P + Tencent Relay file transfer!
"""

import argparse
import ctypes
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Pure-Python secp128r1 ECDH (SEC 2)
# ---------------------------------------------------------------------------
SECP128R1_P = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF
SECP128R1_A = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFC
SECP128R1_B = 0xE87579C11079F43DD824993C2CEE5ED3
SECP128R1_GX = 0x161FF7528B899B2D0C28607CA52C5B86
SECP128R1_GY = 0xCF5AC8395BAFEB13C02DA292DDED7A83
SECP128R1_N = 0xFFFFFFFE0000000075A30D1B9038A115


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    p = SECP128R1_P
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + SECP128R1_A) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _ec_mul(k, point):
    res = None
    addend = point
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return res


def parse_secp128r1_private_pem(pem_str: str) -> int:
    import base64
    lines = [ln.strip() for ln in pem_str.strip().splitlines() if not ln.startswith("-----")]
    der = base64.b64decode("".join(lines))
    # Inside PKCS#8 or SEC1 DER for secp128r1, the private key is an OCTET STRING of length 16 (0x04 0x10 <16 bytes>)
    # Specifically in PKCS#8: SEQUENCE { version, algId, OCTET STRING { SEQUENCE { version=1, OCTET STRING(16 bytes) ... } } }
    idx = der.find(b"\x02\x01\x01\x04\x10")
    if idx != -1:
        priv_bytes = der[idx + 5 : idx + 21]
        return int.from_bytes(priv_bytes, "big")
    raise ValueError("Could not locate 16-byte secp128r1 private key in PEM")


def ec_public_hex(priv_d: int) -> str:
    x, y = _ec_mul(priv_d, (SECP128R1_GX, SECP128R1_GY))
    pub = b"\x04" + x.to_bytes(16, "big") + y.to_bytes(16, "big")
    return pub.hex().upper()


def ec_agree_control_key(priv_d: int, server_pub_hex: str) -> bytes:
    raw = bytes.fromhex(server_pub_hex)
    if len(raw) != 33 or raw[0] != 4:
        raise ValueError("Invalid uncompressed secp128r1 public key")
    sx = int.from_bytes(raw[1:17], "big")
    sy = int.from_bytes(raw[17:33], "big")
    shared = _ec_mul(priv_d, (sx, sy))
    if shared is None:
        raise ValueError("ECDH produced point at infinity")
    secret = shared[0].to_bytes(16, "big")
    return secret.hex().upper().encode("ascii")  # 32 ASCII hex bytes -> AES-256 key


# ---------------------------------------------------------------------------
# 2. Windows CNG (bcrypt.dll) AES-256-ECB with PKCS#7 padding
# ---------------------------------------------------------------------------
_bcrypt = ctypes.WinDLL("bcrypt.dll")
BCRYPT_BLOCK_PADDING = 0x00000001


def _aes256_ecb(key: bytes, data: bytes, encrypt: bool) -> bytes:
    h_alg = ctypes.c_void_p()
    status = _bcrypt.BCryptOpenAlgorithmProvider(
        ctypes.byref(h_alg), ctypes.c_wchar_p("AES"), None, 0
    )
    if status != 0:
        raise OSError(f"BCryptOpenAlgorithmProvider failed: 0x{status & 0xffffffff:x}")
    try:
        mode = ctypes.create_unicode_buffer("ChainingModeECB")
        status = _bcrypt.BCryptSetProperty(
            h_alg,
            ctypes.c_wchar_p("ChainingMode"),
            mode,
            ctypes.sizeof(mode),
            0,
        )
        if status != 0:
            raise OSError(f"BCryptSetProperty failed: 0x{status & 0xffffffff:x}")
        h_key = ctypes.c_void_p()
        key_buf = (ctypes.c_ubyte * len(key))(*key)
        status = _bcrypt.BCryptGenerateSymmetricKey(
            h_alg, ctypes.byref(h_key), None, 0, key_buf, len(key), 0
        )
        if status != 0:
            raise OSError(f"BCryptGenerateSymmetricKey failed: 0x{status & 0xffffffff:x}")
        try:
            in_buf = (ctypes.c_ubyte * len(data))(*data)
            out_len = ctypes.c_ulong(0)
            fn = _bcrypt.BCryptEncrypt if encrypt else _bcrypt.BCryptDecrypt
            status = fn(
                h_key, in_buf, len(data), None, None, 0, None, 0, ctypes.byref(out_len), BCRYPT_BLOCK_PADDING
            )
            if status != 0:
                raise OSError(f"BCrypt size query failed: 0x{status & 0xffffffff:x}")
            out_buf = (ctypes.c_ubyte * out_len.value)()
            actual_len = ctypes.c_ulong(0)
            status = fn(
                h_key,
                in_buf,
                len(data),
                None,
                None,
                0,
                out_buf,
                out_len.value,
                ctypes.byref(actual_len),
                BCRYPT_BLOCK_PADDING,
            )
            if status != 0:
                raise OSError(f"BCrypt crypto op failed: 0x{status & 0xffffffff:x}")
            return bytes(out_buf[: actual_len.value])
        finally:
            _bcrypt.BCryptDestroyKey(h_key)
    finally:
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


# ---------------------------------------------------------------------------
# 3. Pure-Python Snappy raw decompressor
# ---------------------------------------------------------------------------
def snappy_decompress(data: bytes) -> bytes:
    pos = 0
    n = len(data)
    # Read varint uncompressed length
    uncompressed_len = 0
    shift = 0
    while pos < n:
        b = data[pos]
        pos += 1
        uncompressed_len |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    out = bytearray()
    while pos < n:
        tag = data[pos]
        pos += 1
        tag_type = tag & 0x03
        if tag_type == 0:
            length = tag >> 2
            if length < 60:
                length += 1
            else:
                extra = length - 59
                length = int.from_bytes(data[pos : pos + extra], "little") + 1
                pos += extra
            out.extend(data[pos : pos + length])
            pos += length
        else:
            if tag_type == 1:
                length = ((tag >> 2) & 0x07) + 4
                offset = ((tag & 0xE0) << 3) | data[pos]
                pos += 1
            elif tag_type == 2:
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos : pos + 2], "little")
                pos += 2
            else:
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos : pos + 4], "little")
                pos += 4
            for _ in range(length):
                out.append(out[-offset])
    return bytes(out)


# ---------------------------------------------------------------------------
# 4. Minimal Protobuf Wire Codec
# ---------------------------------------------------------------------------
def _encode_varint(val: int) -> bytes:
    if val < 0:
        val &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_varint(field: int, val: int) -> bytes:
    return _encode_varint((field << 3) | 0) + _encode_varint(val)


def pb_bytes(field: int, val: bytes) -> bytes:
    return _encode_varint((field << 3) | 2) + _encode_varint(len(val)) + val


def pb_str(field: int, val: str) -> bytes:
    return pb_bytes(field, val.encode("utf-8"))


def pb_decode(data: bytes) -> dict:
    """Decode protobuf into {field_num: [values...]} where values are int or bytes."""
    pos = 0
    n = len(data)
    fields = {}
    while pos < n:
        tag = 0
        shift = 0
        while pos < n:
            b = data[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fnum = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            val = 0
            shift = 0
            while pos < n:
                b = data[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            fields.setdefault(fnum, []).append(val)
        elif wtype == 2:
            ln = 0
            shift = 0
            while pos < n:
                b = data[pos]
                pos += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            val = data[pos : pos + ln]
            pos += ln
            fields.setdefault(fnum, []).append(val)
        elif wtype == 5:
            val = data[pos : pos + 4]
            pos += 4
            fields.setdefault(fnum, []).append(val)
        elif wtype == 1:
            val = data[pos : pos + 8]
            pos += 8
            fields.setdefault(fnum, []).append(val)
        else:
            raise ValueError(f"Unsupported protobuf wire type {wtype}")
    return fields


def pb_first(fields: dict, fnum: int, default=None):
    vals = fields.get(fnum)
    return vals[0] if vals else default


# ---------------------------------------------------------------------------
# 5. WeType Control Session (reusing wxc identity.json)
# ---------------------------------------------------------------------------
HOST = "https://wetype.weixin.qq.com"
VERSION = "3.5.4.57423"
SIGN_SALT = "aI0wC6qT1nB3nN5r"
BOOTSTRAP_KEY = b"G7E1C8B0D7D7E4L3J2U9D6W0B2M8Q6O5"


def default_state_dir() -> Path:
    env = os.environ.get("WXC_STATE")
    if env:
        return Path(env)
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "wxc"
    return Path.home() / ".config" / "wxc"


class WeTypeSession:
    def __init__(self, state_dir: Path | None = None):
        self.state_dir = state_dir or default_state_dir()
        id_path = self.state_dir / "identity.json"
        if not id_path.exists():
            raise FileNotFoundError(f"wxc identity not found at {id_path}. Run `wxc pair <code_6> --name <name>` first.")
        self.state = json.loads(id_path.read_text(encoding="utf-8"))
        self.priv_d = parse_secp128r1_private_pem(self.state["private_pem"])
        self.uin = int(self.state["uin"])
        self.device_name = self.state["device_name"]
        self.device_code = self.state["device_code"]
        self.server_key = self.state.get("server_key", "")
        self.key: bytes | None = None
        self.offset_ms = 0
        self.task = 1

    def _ts(self) -> int:
        return int(time.time() * 1000) + self.offset_ms

    def _request(self, endpoint: str, plain: bytes, key: bytes | None, task: int, subcmd: int | None = None) -> bytes:
        body = _aes256_ecb(key, plain, encrypt=True) if key is not None else plain
        trace_id = os.urandom(8).hex()
        headers = {
            "Kb-OsType": "1",
            "Kb-Version": VERSION,
            "Kb-SystemVersion": "34",
            "Kb-PackageType": "2",
            "Kb-TimeStamp": str(self._ts()),
            "Kb-BodyMd5": hashlib.md5(body).hexdigest().upper(),
            "Kb-TraceId": trace_id,
            "Kb-TaskId": str(task),
            "Kb-Scene": "1",
            "Kb-CompressionType": "1",
            "Content-Type": "application/octet-stream",
            "Use_DebugNet": "0",
        }
        order = ["Kb-OsType", "Kb-Version", "Kb-Scene"]
        if endpoint == "/oauth_pubkey_v2":
            headers["Kb-Uin"] = str(self.uin)
            headers["Kb-DeviceCodeRestrictionV2"] = "1"
            order += ["Kb-TimeStamp", "Kb-BodyMd5", "Kb-TraceId", "Kb-TaskId"]
        elif endpoint == "/api_v2":
            assert subcmd is not None and key is not None
            headers["Kb-Uin"] = str(self.uin)
            headers["Kb-CmdId"] = "4814"
            headers["Kb-SubCmdId"] = str(subcmd)
            headers["Kb-SharedKeySuffix"] = key[28:].decode("ascii")
            order += ["Kb-CmdId", "Kb-SubCmdId", "Kb-TimeStamp", "Kb-BodyMd5", "Kb-Uin", "Kb-TraceId", "Kb-TaskId"]
        if endpoint != "/timestamp":
            sign_input = "".join(headers[k] for k in order) + SIGN_SALT
            headers["Kb-Sign"] = hashlib.sha256(sign_input.encode("utf-8")).hexdigest().upper()

        req = urllib.request.Request(HOST + endpoint, data=body, headers=headers, method="POST")
        # Bypass system proxy just like wx-ime-sdk (.no_proxy())
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=20) as resp:
            raw = resp.read()
            comp = resp.headers.get("Kb-CompressionType", "1")
        out = _aes256_ecb(key, raw, encrypt=False) if key is not None else raw
        if comp == "2":
            out = snappy_decompress(out)
        return out

    def connect(self):
        t0 = int(time.time() * 1000)
        ts_raw = self._request("/timestamp", b"", None, 0)
        t1 = int(time.time() * 1000)
        ts_pb = pb_decode(ts_raw)
        server_ms = pb_first(ts_pb, 1, 0)
        if not server_ms:
            raise RuntimeError("Failed to get server timestamp")
        self.offset_ms = server_ms - (t0 + t1) // 2

        dev_info = f"UniClipboard;research;standalone;{self.device_name};sdk 34;PHONE"
        ecdh_req = (
            pb_str(1, ec_public_hex(self.priv_d))
            + pb_str(2, self.server_key)
            + pb_varint(3, 0)
            + pb_str(4, self.device_code)
            + pb_varint(5, self.uin)
            + pb_str(7, "")
            + pb_str(8, dev_info)
            + pb_str(9, self.device_name)
        )
        ecdh_raw = self._request("/oauth_pubkey_v2", ecdh_req, BOOTSTRAP_KEY, 2147483646)
        ecdh_pb = pb_decode(ecdh_raw)
        status = pb_first(ecdh_pb, 1, 0)
        if status != 0:
            raise RuntimeError(f"ECDH failed with status={status}")
        new_server_key = pb_first(ecdh_pb, 2, b"").decode("utf-8")
        self.key = ec_agree_control_key(self.priv_d, new_server_key)
        self.server_key = new_server_key

    def api(self, subcmd: int, body: bytes) -> bytes:
        assert self.key is not None
        ts = self._ts()
        dev_info = f"UniClipboard;research;standalone;{self.device_name};sdk 34;PHONE"
        hdr_items = b"".join(
            pb_bytes(1, pb_str(1, k) + pb_str(2, v))
            for k, v in [
                ("vid", str(self.uin)),
                ("app_ver", VERSION),
                ("platform", "1"),
                ("device", dev_info),
                ("channelid", ""),
                ("client_timestamp", str(ts)),
            ]
        )
        env = pb_varint(2, self.uin) + pb_varint(3, subcmd) + pb_bytes(4, hdr_items) + pb_bytes(5, body)
        self.task += 1
        resp_raw = self._request("/api_v2", env, self.key, self.task, subcmd=subcmd)
        base_resp = pb_decode(resp_raw)
        biz = pb_first(base_resp, 6)
        if biz is None:
            raise RuntimeError(f"API cmd {subcmd} missing business body")
        return biz

    def get_group_devices(self) -> list[dict]:
        req = pb_varint(1, self.uin) + pb_varint(2, 1) + pb_varint(3, 1)
        resp = pb_decode(self.api(34, req))
        grp_bytes = pb_first(resp, 1)
        if not grp_bytes:
            return []
        grp = pb_decode(grp_bytes)
        devices = []
        for dev_b in grp.get(2, []):
            bi = pb_decode(dev_b)
            duin = pb_first(bi, 1, 0)
            gd = pb_decode(pb_first(bi, 2, b""))
            devices.append(
                {
                    "uin": duin,
                    "name": pb_first(gd, 1, b"").decode("utf-8", "replace"),
                    "platform": pb_first(gd, 2, 0),
                    "supports_file_transfer": bool(pb_first(gd, 5, 0)),
                }
            )
        return devices


# ---------------------------------------------------------------------------
# 6. Official WeType flurry.dll Locator
# ---------------------------------------------------------------------------
WETYPE_BASE = Path(r"C:\Program Files\Tencent\WeType")


def find_flurry_dll() -> Path:
    candidates = sorted(WETYPE_BASE.glob("*/flurry.dll"), reverse=True)
    if not candidates:
        raise FileNotFoundError(f"flurry.dll not found under {WETYPE_BASE}")
    return candidates[0]


# ---------------------------------------------------------------------------
# 7. High-Level File Transfer Flow (cmd 77 + cmd 75 + FlurryWXP2P)
# ---------------------------------------------------------------------------
def _classify_ip_rank(ip_str: str) -> int | None:
    """Classify an IP address for direct mTLS gRPC transfer.
    Lower rank = preferred. Returns None for unusable/fake/loopback/link-local IPs.
      0: Private LAN IPv4 (192.168/16, 10/8, 172.16/12)
      1: Tailscale Mesh IPv4 (100.64.0.0/10)
      2: Global Public IPv6 (2000::/3 — direct cross-network over 4G/5G/broadband)
      3: Tailscale Mesh IPv6 (fd7a:115c:a1e0::/48)
      4: Global Public IPv4
    """
    import ipaddress

    clean = ip_str.split("%", 1)[0].strip()
    if not clean:
        return None
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return None

    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return None

    if isinstance(addr, ipaddress.IPv4Address):
        # Exclude Clash/proxy fake-IP (198.18.0.0/15)
        if addr in ipaddress.IPv4Network("198.18.0.0/15"):
            return None
        # Tailscale CGNAT (100.64.0.0/10)
        if addr in ipaddress.IPv4Network("100.64.0.0/10"):
            return 1
        if addr.is_private:
            return 0
        if addr.is_global:
            return 4
        return None

    # IPv6
    # Exclude Clash fake-IPv6 (fdfe:dcba:9876::/48)
    if addr in ipaddress.IPv6Network("fdfe:dcba:9876::/48"):
        return None
    # Tailscale IPv6 ULA
    if addr in ipaddress.IPv6Network("fd7a:115c:a1e0::/48"):
        return 3
    # Global routable IPv6 (2000::/3)
    if addr.is_global:
        return 2
    return None


def get_local_lan_ips() -> list[str]:
    """Return prioritized direct-connect local IPs: LAN IPv4, Tailscale IPv4, Global IPv6, Tailscale IPv6."""
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None):
            ip = res[4][0].split("%", 1)[0].strip()
            if ip in seen:
                continue
            rank = _classify_ip_rank(ip)
            if rank is not None:
                seen.add(ip)
                ranked.append((rank, ip))
    except Exception:
        pass
    ranked.sort(key=lambda x: x[0])
    return [ip for _, ip in ranked] or ["127.0.0.1"]


def generate_flurry_credentials() -> tuple[bytes, bytes, bytes, bytes, bytes, str]:
    """Use official flurry.dll's Flurry::GenerateGrpcCredentials to get
    (ca_pem, client_key_pem, client_cert_pem, server_key_pem, server_cert_pem, server_name).
    """
    dll_path = find_flurry_dll()
    os.add_dll_directory(str(dll_path.parent))
    dll = ctypes.CDLL(str(dll_path))
    gen = getattr(dll, "?GenerateGrpcCredentials@Flurry@flurry@@SAXPEAXP6AX0PEBUGrpcLocalCredentials@2@PEBD@Z@Z")

    class GrpcLocalCredentials(ctypes.Structure):
        _fields_ = [
            ("ca_pem", ctypes.c_char_p),
            ("client_key_pem", ctypes.c_char_p),
            ("client_cert_pem", ctypes.c_char_p),
            ("server_key_pem", ctypes.c_char_p),
            ("server_cert_pem", ctypes.c_char_p),
            ("server_name", ctypes.c_char_p),
        ]

    holder = {}
    CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(GrpcLocalCredentials), ctypes.c_char_p)

    def cb(ctx, creds_ptr, err):
        if creds_ptr:
            c = creds_ptr.contents
            holder["ca"] = c.ca_pem
            holder["cli_key"] = c.client_key_pem
            holder["cli_cert"] = c.client_cert_pem
            holder["srv_key"] = c.server_key_pem
            holder["srv_cert"] = c.server_cert_pem
            holder["sni"] = c.server_name.decode("utf-8", "replace") if c.server_name else ""

    cb_fn = CB(cb)
    gen.argtypes = [ctypes.c_void_p, CB]
    gen.restype = None
    gen(None, cb_fn)
    if not holder.get("ca") or not holder.get("cli_cert") or not holder.get("cli_key"):
        raise RuntimeError("Failed to generate gRPC credentials via flurry.dll")
    return (
        holder["ca"],
        holder["cli_key"],
        holder["cli_cert"],
        holder["srv_key"],
        holder["srv_cert"],
        holder["sni"],
    )


def generate_flurry_ca_pem() -> bytes:
    return generate_flurry_credentials()[0]


def _prioritize_lan_endpoints(lan_list: list[dict]) -> list[tuple[str, int]]:
    """Sort peer direct endpoints: LAN IPv4 -> Tailscale IPv4 -> Global IPv6 -> Tailscale IPv6 -> Public IPv4."""
    seen: set[tuple[str, int]] = set()
    ranked: list[tuple[int, str, int]] = []
    for item in lan_list:
        ip = str(item.get("ip", "")).split("%", 1)[0].strip()
        port = int(item.get("port", 0) or 0)
        if not ip or port <= 0 or port > 65535:
            continue
        rank = _classify_ip_rank(ip)
        if rank is None:
            continue
        if (ip, port) not in seen:
            seen.add((ip, port))
            ranked.append((rank, ip, port))
    ranked.sort(key=lambda x: x[0])
    return [(ip, port) for _, ip, port in ranked]


def _probe_fastest_endpoint(endpoints: list[tuple[str, int]], timeout: float = 2.0, verbose: bool = False) -> tuple[str, int] | None:
    """Probe all candidate (ip, port) endpoints in parallel and return the first reachable one."""
    import concurrent.futures

    if not endpoints:
        return None

    def _try_ep(ep: tuple[str, int]) -> tuple[str, int] | None:
        ip, port = ep
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return ep
        except OSError as e:
            if verbose:
                print(f"[grpc] TCP probe {ip}:{port} failed: {e}", file=sys.stderr, flush=True)
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(endpoints))) as pool:
        futs = [pool.submit(_try_ep, ep) for ep in endpoints]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res is not None:
                return res
    return None


def _flurry_file_msg(kind: int, info_bytes: bytes | None = None) -> bytes:
    action = pb_varint(1, kind) + (pb_bytes(2, info_bytes) if info_bytes else b"")
    return pb_bytes(1, action)


GRPC_HIGH_PERF_OPTIONS = [
    ("grpc.max_send_message_length", 16 * 1024 * 1024),
    ("grpc.max_receive_message_length", 16 * 1024 * 1024),
    ("grpc.http2.bdp_probe", 1),
    ("grpc.http2.max_frame_size", 4 * 1024 * 1024),
    ("grpc.http2.write_buffer_size", 4 * 1024 * 1024),
    ("grpc.keepalive_time_ms", 20000),
    ("grpc.keepalive_timeout_ms", 10000),
]


def _run_pipelined_transfer(
    file_path: Path,
    info_bytes: bytes,
    out_q,
    resp_iter,
    tag: str,
    ep_label: str,
    block_size: int = 2 * 1024 * 1024,
    max_in_flight: int = 2,
    verbose: bool = False,
) -> tuple[float, float]:
    """Sliding-window pipelined Flurry FileService chunk sender (client & server shared).
    Uses max_in_flight=2 (4 MiB) + exact/cumulative ACK matching + 25s stall watchdog to prevent 90% tail hangs.
    Returns (elapsed_sec, speed_mbps).
    """
    import threading

    file_size = file_path.stat().st_size
    sem = threading.Semaphore(max_in_flight)
    pending_lock = threading.Lock()
    pending: dict[tuple[int, int], int] = {}
    t_start = time.perf_counter()
    state = {"acked": 0, "eof_sent": False, "last_ack_ts": t_start}
    done_ev = threading.Event()
    err_box: list[Exception] = []
    last_log = [t_start - 10.0]

    def _fail(exc: Exception):
        if not err_box:
            err_box.append(exc)
        done_ev.set()
        for _ in range(max_in_flight + 2):
            sem.release()
        out_q.put(None)

    def _reader():
        try:
            for raw_resp in resp_iter:
                msg = pb_decode(raw_resp)
                act_raw = pb_first(msg, 1)
                if not act_raw:
                    continue
                act = pb_decode(act_raw)
                kind = pb_first(act, 1, 0)
                if kind == 100:
                    continue
                elif kind == 200:
                    f8 = pb_first(msg, 8)
                    if f8 is not None:
                        out_q.put(_flurry_file_msg(5) + pb_bytes(8, f8))
                    biz = pb_first(msg, 5)
                    if biz:
                        env = pb_decode(biz)
                        if pb_first(env, 1, 0) == 1001:
                            raise RuntimeError("Peer disconnected during gRPC transfer")
                elif kind == 4:
                    raise RuntimeError("Peer canceled gRPC download")
                elif kind == 3:
                    # Explicit file complete signal from peer
                    with pending_lock:
                        pending.clear()
                        state["acked"] = file_size
                        state["last_ack_ts"] = time.perf_counter()
                    done_ev.set()
                    out_q.put(None)
                    return
                elif kind == 5:
                    r_start = pb_first(msg, 3, -1)
                    r_end = pb_first(msg, 4, -1)
                    finished = False
                    acked_now = -1
                    with pending_lock:
                        matched = []
                        if (r_start, r_end) in pending:
                            matched.append((r_start, r_end))
                        elif r_start >= 0 and r_end >= r_start:
                            for rng in list(pending.keys()):
                                if r_start <= rng[0] and r_end >= rng[1]:
                                    matched.append(rng)
                        if matched:
                            for rng in matched:
                                state["acked"] += pending.pop(rng)
                                sem.release()
                            state["last_ack_ts"] = time.perf_counter()
                            acked_now = state["acked"]
                            if (state["eof_sent"] and not pending) or (r_end >= file_size and state["eof_sent"]):
                                pending.clear()
                                finished = True
                    if acked_now >= 0:
                        now = time.perf_counter()
                        if verbose or (now - last_log[0]) >= 1.0 or acked_now >= file_size:
                            last_log[0] = now
                            el = max(now - t_start, 1e-4)
                            mb_done = acked_now / (1024 * 1024)
                            mb_tot = file_size / (1024 * 1024)
                            pct = (acked_now * 100.0 / file_size) if file_size else 100.0
                            print(
                                f"[{tag}] Progress: {mb_done:.2f} / {mb_tot:.2f} MB ({pct:.1f}%, {mb_done / el:.2f} MB/s, ep={ep_label})",
                                file=sys.stderr,
                                flush=True,
                            )
                    if finished:
                        done_ev.set()
                        out_q.put(None)
                        return
                elif verbose:
                    print(f"[{tag}] Ignored action kind={kind}", file=sys.stderr, flush=True)

            with pending_lock:
                all_done = state["eof_sent"] and not pending
            if not all_done and not done_ev.is_set():
                _fail(RuntimeError("gRPC stream closed before all chunks were ACKed"))
        except Exception as e:
            _fail(e)

    reader_t = threading.Thread(target=_reader, daemon=True)
    reader_t.start()

    try:
        # 1. Native control init (kind=100) + File metadata (kind=1)
        out_q.put(_flurry_file_msg(100))
        out_q.put(_flurry_file_msg(1, info_bytes) + pb_varint(6, 0))

        # 2. Stream 2 MiB chunks with sliding-window pipelining
        offset = 0
        with open(file_path, "rb") as f:
            while True:
                if not sem.acquire(timeout=25.0):
                    _fail(TimeoutError(f"gRPC transfer stalled waiting for ACK at {offset * 100.0 / max(file_size, 1):.1f}%"))
                    break
                if err_box or done_ev.is_set():
                    break
                data = f.read(block_size)
                start = offset
                end = start + len(data)
                with pending_lock:
                    pending[(start, end)] = len(data)
                chunk = (
                    _flurry_file_msg(2, info_bytes)
                    + pb_bytes(2, data)
                    + pb_varint(3, start)
                    + pb_varint(4, end)
                    + pb_varint(6, 1)
                )
                out_q.put(chunk)
                offset = end
                if offset >= file_size:
                    break

        with pending_lock:
            state["eof_sent"] = True
            if not pending and not done_ev.is_set():
                done_ev.set()
                out_q.put(None)

        # Wait for tail ACKs with 25s stall watchdog
        while not done_ev.wait(timeout=1.0):
            with pending_lock:
                idle = time.perf_counter() - state["last_ack_ts"]
                pct = state["acked"] * 100.0 / max(file_size, 1)
            if idle >= 25.0:
                _fail(TimeoutError(f"gRPC tail ACK stalled at {pct:.1f}% for {idle:.0f}s"))
                break
        reader_t.join(timeout=2.0)
        if err_box:
            raise err_box[0]
        if not done_ev.is_set():
            raise TimeoutError("Timed out waiting for gRPC chunk ACKs")
    except Exception:
        out_q.put(None)
        raise

    elapsed = time.perf_counter() - t_start
    speed = (file_size / (1024 * 1024)) / max(elapsed, 1e-4)
    print(f"[{tag}] Transfer complete in {elapsed:.2f}s ({speed:.2f} MB/s)", file=sys.stderr, flush=True)
    return round(elapsed, 2), round(speed, 2)


def send_file_grpc(
    file_path: Path,
    peer_ca: bytes,
    peer_grpc: dict,
    local_cert_pem: bytes,
    local_key_pem: bytes,
    verbose: bool = False,
) -> dict:
    """High-speed direct gRPC over mTLS/TCP transfer (LAN / Tailscale / Public IPv6)."""
    import queue
    import grpc
    import blake3

    server_name = str(peer_grpc.get("server_name", "")).strip()
    avail = peer_grpc.get("available_nets", {})
    raw_eps = list(avail.get("lan", [])) + list(avail.get("wan", []))
    endpoints = _prioritize_lan_endpoints(raw_eps)
    if not server_name or not endpoints:
        raise RuntimeError("No usable peer gRPC direct endpoints")

    target_ep = _probe_fastest_endpoint(endpoints, timeout=2.0, verbose=verbose)
    if not target_ep:
        raise RuntimeError(f"All peer gRPC direct endpoints unreachable: {endpoints}")

    ip, port = target_ep
    addr = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    print(f"[grpc] Connecting mTLS direct gRPC -> {addr} (sni={server_name})...", file=sys.stderr, flush=True)

    creds = grpc.ssl_channel_credentials(
        root_certificates=peer_ca,
        private_key=local_key_pem,
        certificate_chain=local_cert_pem,
    )
    opts = [
        ("grpc.ssl_target_name_override", server_name),
        ("grpc.enable_http_proxy", 0),
    ] + GRPC_HIGH_PERF_OPTIONS
    channel = grpc.secure_channel(addr, creds, options=opts)
    try:
        grpc.channel_ready_future(channel).result(timeout=5.0)
        file_size = file_path.stat().st_size
        block_size = 2 * 1024 * 1024

        hasher = blake3.blake3()
        with open(file_path, "rb") as f:
            while True:
                buf = f.read(block_size)
                if not buf:
                    break
                hasher.update(buf)
        file_id = hasher.hexdigest()
        info_bytes = pb_str(1, file_id) + pb_str(2, file_path.name) + pb_varint(3, file_size)

        send_q: "queue.Queue[bytes | None]" = queue.Queue()

        def req_iter():
            while True:
                item = send_q.get()
                if item is None:
                    break
                yield item

        rpc = channel.stream_stream(
            "/flurry.FileService/TransferFiles",
            request_serializer=lambda x: x,
            response_deserializer=lambda x: x,
        )
        responses = rpc(req_iter())

        elapsed, speed = _run_pipelined_transfer(
            file_path,
            info_bytes,
            send_q,
            responses,
            tag="grpc",
            ep_label=addr,
            block_size=block_size,
            max_in_flight=2,
            verbose=verbose,
        )
        return {
            "endpoint": addr,
            "elapsed_sec": elapsed,
            "speed_mbps": speed,
        }
    finally:
        channel.close()


def send_file_grpc_server(
    file_path: Path,
    sess: WeTypeSession,
    code: str,
    peer_ca: bytes,
    local_ca: bytes,
    link_json: bytes,
    srv_key: bytes,
    srv_cert: bytes,
    server_name: str,
    capabilities: int = 6,
    wait_sec: float = 8.0,
    verbose: bool = False,
    precomputed_file_id: str = "",
) -> dict:
    """Start dual-stack [::]:0 mTLS gRPC server and publish LAN + Tailscale + Public IPv6 via cmd 74."""
    import concurrent.futures
    import queue
    import threading
    import grpc
    import blake3

    local_ips = [ip for ip in get_local_lan_ips() if not ip.startswith("127.")]
    if not local_ips or not srv_key or not srv_cert or not server_name:
        raise RuntimeError("Local direct IPs or server mTLS credentials unavailable")

    file_size = file_path.stat().st_size
    block_size = 2 * 1024 * 1024
    if precomputed_file_id:
        file_id = precomputed_file_id
    else:
        hasher = blake3.blake3()
        with open(file_path, "rb") as f:
            while True:
                buf = f.read(block_size)
                if not buf:
                    break
                hasher.update(buf)
        file_id = hasher.hexdigest()
    info_bytes = pb_str(1, file_id) + pb_str(2, file_path.name) + pb_varint(3, file_size)

    connected_ev = threading.Event()
    done_ev = threading.Event()
    result_box: dict = {}
    error_box: list[Exception] = []

    def handle_transfer(req_iter, context):
        peer_addr = context.peer()
        print(f"[grpc-srv] Peer connected over direct TCP: {peer_addr}!", file=sys.stderr, flush=True)
        connected_ev.set()
        out_q: "queue.Queue[bytes | None]" = queue.Queue()

        def _worker():
            try:
                elapsed, speed = _run_pipelined_transfer(
                    file_path,
                    info_bytes,
                    out_q,
                    req_iter,
                    tag="grpc-srv",
                    ep_label=peer_addr,
                    block_size=block_size,
                    max_in_flight=2,
                    verbose=verbose,
                )
                result_box["endpoint"] = f"[::]:{port} <- {peer_addr}"
                result_box["elapsed_sec"] = elapsed
                result_box["speed_mbps"] = speed
            except Exception as e:
                error_box.append(e)
                out_q.put(None)
            finally:
                done_ev.set()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        while True:
            item = out_q.get()
            if item is None:
                break
            yield item
        t.join(timeout=2.0)

    handler = grpc.method_handlers_generic_handler(
        "flurry.FileService",
        {"TransferFiles": grpc.stream_stream_rpc_method_handler(handle_transfer)},
    )
    server = grpc.server(
        concurrent.futures.ThreadPoolExecutor(max_workers=4),
        options=GRPC_HIGH_PERF_OPTIONS,
    )
    server.add_generic_rpc_handlers((handler,))
    srv_creds = grpc.ssl_server_credentials(
        [(srv_key, srv_cert)],
        root_certificates=peer_ca,
        require_client_auth=True,
    )
    port = server.add_secure_port("[::]:0", srv_creds)
    if port <= 0:
        port = server.add_secure_port("0.0.0.0:0", srv_creds)
    if port <= 0:
        raise RuntimeError("Failed to bind local mTLS gRPC server port")
    server.start()
    try:
        grpc_json = json.dumps(
            {
                "platform": 6,
                "server_name": server_name,
                "device_name": sess.device_name,
                "available_nets": {
                    "lan": [{"ip": ip, "port": port} for ip in local_ips],
                },
            }
        ).encode("utf-8")
        join_req = (
            pb_str(1, code)
            + pb_bytes(2, local_ca)
            + pb_bytes(3, link_json)
            + pb_bytes(4, grpc_json)
            + pb_bytes(5, b"{}")
            + pb_varint(6, 0)
            + pb_varint(7, capabilities)
        )
        join_resp = pb_decode(sess.api(74, join_req))
        j_status = pb_first(join_resp, 1, 0)
        print(
            f"[grpc-srv] Dual-stack [::]:{port} advertising {len(local_ips)} direct IPs {local_ips} (cmd 74 status={j_status}), waiting {wait_sec:.0f}s...",
            file=sys.stderr,
            flush=True,
        )
        if not connected_ev.wait(timeout=wait_sec):
            raise TimeoutError(f"Peer did not connect to local gRPC server within {wait_sec:.0f}s")
        if not done_ev.wait(timeout=300):
            raise TimeoutError("gRPC server transfer timed out")
        if error_box:
            raise error_box[0]
        return result_box
    finally:
        server.stop(0.5)


def resolve_peer(devices: list[dict], local_uin: int, target: str) -> dict:
    candidates = [d for d in devices if d["uin"] != local_uin]
    if target.isdigit():
        t_uin = int(target)
        for d in candidates:
            if d["uin"] == t_uin:
                return d
    low = target.lower()
    # Exact match first
    for d in candidates:
        if d["name"].lower() == low:
            return d
    # Substring match
    matches = [d for d in candidates if low in d["name"].lower()]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValueError(f"Ambiguous peer '{target}': {[m['name'] for m in matches]}")
    raise ValueError(f"Peer '{target}' not found. Available: {[(d['name'], d['uin']) for d in candidates]}")


def _resolve_default_bark_url() -> str:
    """Resolve WETYPE_BARK_URL from process env, falling back to Windows HKCU\\Environment registry."""
    val = os.environ.get("WETYPE_BARK_URL", "").strip()
    if val:
        return val
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                reg_val, _ = winreg.QueryValueEx(k, "WETYPE_BARK_URL")
                if isinstance(reg_val, str) and reg_val.strip():
                    return reg_val.strip()
        except Exception:
            pass
    return ""


def _notify_bark_async(
    bark_url: str,
    title: str,
    body: str,
    group: str = "WeType",
    level: str = "timeSensitive",
    sound: str = "minuet",
    click_url: str = "",
    copy_text: str = "",
):
    """Send iOS Bark Time-Sensitive notification on background thread; returns (thread_or_None, status_dict)."""
    status = {"sent": False, "error": ""}
    if not bark_url:
        status["error"] = "WETYPE_BARK_URL not configured"
        return None, status
    import threading
    import urllib.request

    def _send():
        try:
            data = {"title": title, "body": body, "group": group, "sound": sound, "level": level}
            if click_url:
                data["url"] = click_url
            if copy_text:
                data["copy"] = copy_text
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                bark_url.rstrip("/"),
                data=payload,
                headers={"Content-Type": "application/json; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read().decode("utf-8", "replace")
                if resp.status == 200:
                    status["sent"] = True
                    print(f"[bark] Push ok: {raw}", file=sys.stderr, flush=True)
                else:
                    status["error"] = f"HTTP {resp.status}: {raw}"
                    print(f"[bark] Push failed: {status['error']}", file=sys.stderr, flush=True)
        except Exception as e:
            status["error"] = str(e)
            print(f"[bark] Push error: {e}", file=sys.stderr, flush=True)

    t = threading.Thread(target=_send, daemon=True)
    t.start()
    return t, status


def _is_same_lan_subnet(local_ips: list[str], peer_ips: list[str]) -> bool:
    """Return True if local and peer share a private IPv4 /24 subnet or Tailscale 100.64/10 mesh."""
    if not peer_ips:
        return True  # unknown -> allow trying LAN server
    local_v4_24 = set()
    local_has_ts = False
    for ip in local_ips:
        r = _classify_ip_rank(ip)
        if r == 0 and "." in ip:
            local_v4_24.add(ip.rsplit(".", 1)[0])
        elif r == 1:
            local_has_ts = True
    for ip in peer_ips:
        r = _classify_ip_rank(ip)
        if r == 0 and "." in ip and ip.rsplit(".", 1)[0] in local_v4_24:
            return True
        if r == 1 and local_has_ts:
            return True
    return False


def send_file_wxp2p(
    file_path: Path,
    peer_query: str,
    capabilities: int = 6,
    timeout_sec: int = 90,
    verbose: bool = False,
    bark_url: str = "",
) -> dict:
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    size_mb = file_path.stat().st_size / (1024 * 1024)
    sess = WeTypeSession()
    sess.connect()
    devices = sess.get_group_devices()
    peer = resolve_peer(devices, sess.uin, peer_query)
    peer_uin = peer["uin"]
    print(f"[signaling] Target peer: {peer['name']} (UIN={peer_uin}, platform={peer['platform']})", file=sys.stderr, flush=True)

    ca_pem, cli_key, cli_cert, srv_key, srv_cert, srv_sni = generate_flurry_credentials()
    link_json = json.dumps(
        {"lan": get_local_lan_ips(), "device_name": sess.device_name, "preferred_client": False}
    ).encode("utf-8")

    # cmd 77: FileInviteRequest
    invite_req = (
        pb_varint(1, peer_uin)
        + pb_bytes(2, ca_pem)
        + pb_bytes(3, link_json)
        + pb_str(4, sess.device_name)
        + pb_varint(5, capabilities)
    )
    invite_resp = pb_decode(sess.api(77, invite_req))
    status = pb_first(invite_resp, 1, 0)
    if status != 0:
        raise RuntimeError(f"FileInviteRequest (cmd 77) failed: status={status}")
    code = pb_first(invite_resp, 2, b"").decode("utf-8")
    print(f"[signaling] Invite accepted! Waiting for peer '{peer['name']}' to accept/join...", file=sys.stderr, flush=True)
    _notify_bark_async(
        bark_url,
        f"📥 收到文件：{file_path.name}",
        f"大小 {size_mb:.2f} MB，来自 {sess.device_name}，请在微信输入法点击「接收」。",
    )

    # Pre-compute BLAKE3 in background while waiting for peer to tap Accept (zero post-accept hash latency)
    prehash_box: dict[str, str] = {}

    def _bg_blake3():
        try:
            import blake3
            h = blake3.blake3()
            with open(file_path, "rb") as fp:
                while True:
                    b = fp.read(2 * 1024 * 1024)
                    if not b:
                        break
                    h.update(b)
            prehash_box["id"] = h.hexdigest()
        except Exception:
            pass

    prehash_t = threading.Thread(target=_bg_blake3, daemon=True)
    prehash_t.start()

    # Poll cmd 75: FilePeerRequest until gRPC direct info and/or dispatch_buf arrives
    deadline = time.time() + timeout_sec
    dispatch_buf = None
    peer_ca = None
    peer_grpc = None
    peer_link_ips: list[str] = []
    grpc_grace_deadline = None
    while time.time() < deadline:
        peer_resp = pb_decode(sess.api(75, pb_str(1, code)))
        p_status = pb_first(peer_resp, 1, 0)
        if p_status != 0:
            raise RuntimeError(f"FilePeerRequest (cmd 75) failed: status={p_status}")
        resp_dispatch = pb_first(peer_resp, 5)
        peer_raw = pb_first(peer_resp, 2)
        if peer_raw:
            peer_info = pb_decode(peer_raw)
            p_state = pb_first(peer_info, 11, 0)
            p_caps = pb_first(peer_info, 13, 0)
            p_dispatch = pb_first(peer_info, 7)
            p_ca = pb_first(peer_info, 2)
            p_link_raw = pb_first(peer_info, 3)
            p_grpc_raw = pb_first(peer_info, 6)
            if p_ca:
                peer_ca = p_ca
            if p_link_raw:
                try:
                    pl = json.loads(p_link_raw.decode("utf-8", "replace"))
                    if isinstance(pl, dict) and isinstance(pl.get("lan"), list):
                        peer_link_ips = [str(x) for x in pl["lan"] if x]
                except Exception:
                    pass
            if p_grpc_raw:
                try:
                    peer_grpc = json.loads(p_grpc_raw.decode("utf-8", "replace"))
                except Exception:
                    pass
            if verbose:
                lan_cnt = len(peer_grpc.get("available_nets", {}).get("lan", [])) if peer_grpc else 0
                print(
                    f"[signaling] Poll: state={p_state} caps={p_caps} "
                    f"grpc_lan={lan_cnt} peer_link={peer_link_ips} "
                    f"resp.dispatch={len(resp_dispatch) if resp_dispatch else 0}B "
                    f"peer.dispatch={len(p_dispatch) if p_dispatch else 0}B",
                    file=sys.stderr,
                    flush=True,
                )
            if p_state == 2:
                p_link = pb_first(peer_info, 3, b"")
                raise RuntimeError(
                    f"Peer rejected the file transfer invitation (caps={p_caps}, link={p_link.decode('utf-8', 'replace')})"
                )
            if p_state in (1, 4):
                raise RuntimeError("Peer canceled the file transfer invitation")
            if resp_dispatch and not dispatch_buf:
                dispatch_buf = resp_dispatch
            elif p_dispatch and not dispatch_buf:
                dispatch_buf = p_dispatch

            avail_nets = peer_grpc.get("available_nets", {}) if peer_grpc else {}
            peer_direct_eps = _prioritize_lan_endpoints(
                list(avail_nets.get("lan", [])) + list(avail_nets.get("wan", []))
            )
            has_grpc_lan = bool(peer_ca and peer_grpc and peer_direct_eps)
            if has_grpc_lan:
                if verbose:
                    print(f"[signaling] Peer direct gRPC endpoints: {peer_direct_eps}", file=sys.stderr, flush=True)
                break
            if dispatch_buf:
                if grpc_grace_deadline is None:
                    grpc_grace_deadline = time.time() + (0.35 if peer_ca else 1.2)
                elif time.time() >= grpc_grace_deadline:
                    break
        elif resp_dispatch:
            dispatch_buf = resp_dispatch
            if grpc_grace_deadline is None:
                grpc_grace_deadline = time.time() + 1.0
            elif time.time() >= grpc_grace_deadline:
                break
        time.sleep(0.25)

    # Fast Path 1: Peer exposed gRPC direct endpoints (LAN / Tailscale / IPv6) -> connect as mTLS gRPC Client
    peer_avail = peer_grpc.get("available_nets", {}) if peer_grpc else {}
    if peer_ca and peer_grpc and _prioritize_lan_endpoints(
        list(peer_avail.get("lan", [])) + list(peer_avail.get("wan", []))
    ):
        try:
            g_res = send_file_grpc(file_path, peer_ca, peer_grpc, cli_cert, cli_key, verbose=verbose)
            return {
                "ok": True,
                "mode": "grpc:LAN",
                "endpoint": g_res["endpoint"],
                "elapsed_sec": g_res["elapsed_sec"],
                "speed_mbps": g_res["speed_mbps"],
                "peer": peer["name"],
                "peer_uin": peer_uin,
                "file": str(file_path.resolve()),
                "size_bytes": file_path.stat().st_size,
            }
        except Exception as e:
            print(f"[grpc] Client fast-path failed ({e}), trying server/WXP2P...", file=sys.stderr, flush=True)

    # Fast Path 2: Only start local mTLS gRPC Server if peer is on same LAN/Tailscale subnet (skips 6s dead wait cross-network!)
    local_ips = get_local_lan_ips()
    same_lan = _is_same_lan_subnet(local_ips, peer_link_ips)
    if peer_ca and not same_lan:
        print(
            f"[signaling] Cross-network detected (local={local_ips[:2]}, peer={peer_link_ips}); skipping LAN gRPC server wait -> fast WXP2P!",
            file=sys.stderr,
            flush=True,
        )
    if peer_ca and same_lan:
        try:
            prehash_t.join(timeout=3.0)
            gs_res = send_file_grpc_server(
                file_path,
                sess,
                code,
                peer_ca,
                ca_pem,
                link_json,
                srv_key,
                srv_cert,
                srv_sni,
                capabilities=capabilities,
                wait_sec=5.0,
                verbose=verbose,
                precomputed_file_id=prehash_box.get("id", ""),
            )
            return {
                "ok": True,
                "mode": "grpc:LAN-server",
                "endpoint": gs_res["endpoint"],
                "elapsed_sec": gs_res["elapsed_sec"],
                "speed_mbps": gs_res["speed_mbps"],
                "peer": peer["name"],
                "peer_uin": peer_uin,
                "file": str(file_path.resolve()),
                "size_bytes": file_path.stat().st_size,
            }
        except Exception as e:
            print(f"[grpc-srv] Server fast-path failed ({e}), falling back to FlurryWXP2P...", file=sys.stderr, flush=True)

    if not dispatch_buf:
        raise TimeoutError("Timed out waiting for peer dispatch_buf (peer may not have accepted)")

    # Fallback Path 2: Native FlurryWXP2P (LAN/WAN/Relay)
    print(f"[signaling] Got dispatch_buf ({len(dispatch_buf)} bytes)! Starting FlurryWXP2P via wxp2p_bridge.dll...", file=sys.stderr, flush=True)
    flurry_dir = str(find_flurry_dll().parent)
    bridge_path = Path(__file__).resolve().parent / "wxp2p_bridge.dll"
    if not bridge_path.exists():
        raise FileNotFoundError(f"wxp2p_bridge.dll not found at {bridge_path}")
    bridge = ctypes.CDLL(str(bridge_path))
    fn = bridge.wxp2p_send_file
    fn.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_int,
    ]
    fn.restype = ctypes.c_int

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="wetype_wxp2p_") as tmp:
        dl_dir = str(Path(tmp) / "dl")
        tmp_dir = str(Path(tmp) / "tmp")
        os.makedirs(dl_dir, exist_ok=True)
        os.makedirs(tmp_dir, exist_ok=True)
        out_mode = ctypes.create_string_buffer(64)
        out_err = ctypes.create_string_buffer(512)
        rc = fn(
            flurry_dir.encode("utf-8"),
            dl_dir.encode("utf-8"),
            tmp_dir.encode("utf-8"),
            dispatch_buf,
            len(dispatch_buf),
            str(file_path.resolve()).encode("utf-8"),
            30,
            max(timeout_sec, 300),
            out_mode,
            64,
            out_err,
            512,
            1 if verbose else 0,
        )
        mode_str = out_mode.value.decode("utf-8", "replace")
        err_str = out_err.value.decode("utf-8", "replace")
        if rc != 0:
            raise RuntimeError(f"FlurryWXP2P send failed (rc={rc}): {err_str}")
        elapsed = time.perf_counter() - t0
        size_bytes = file_path.stat().st_size
        return {
            "ok": True,
            "mode": f"wxp2p:{mode_str}",
            "elapsed_sec": round(elapsed, 2),
            "speed_mbps": round((size_bytes / (1024 * 1024)) / max(elapsed, 1e-4), 2),
            "peer": peer["name"],
            "peer_uin": peer_uin,
            "file": str(file_path.resolve()),
            "size_bytes": size_bytes,
        }


# ---------------------------------------------------------------------------
# 8. 123share.cn Pickup-Code Sharing & Receiving (<=100MB, 4-digit code)
# ---------------------------------------------------------------------------
SHARE_123_HOST = "123share.cn"


def share_123share_upload(
    file_path: Path | None = None,
    text: str | None = None,
    burn: bool = False,
    bark_url: str = "",
) -> dict:
    """Upload a file (<=100MB) or text to 123share.cn and get a 4-digit pickup code + Bark push."""
    import http.client
    import mimetypes
    import secrets

    t0 = time.perf_counter()
    scheme = "https"
    conn = http.client.HTTPSConnection(SHARE_123_HOST, timeout=180)
    try:
        if text is not None:
            body = json.dumps({"text": text, "burn": bool(burn)}, ensure_ascii=False).encode("utf-8")
            conn.request(
                "POST",
                "/api/share/text",
                body=body,
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "User-Agent": "Mozilla/5.0",
                },
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            if resp.status != 200:
                raise RuntimeError(f"123share text upload failed (HTTP {resp.status}): {raw}")
            data = json.loads(raw)
            code = str(data.get("code", "")).strip()
            if not code:
                raise RuntimeError(f"123share returned no pickup code: {data}")
            share_url = f"{scheme}://{SHARE_123_HOST}/?code={code}"
            elapsed = round(time.perf_counter() - t0, 2)
            t_bark, bark_st = _notify_bark_async(
                bark_url,
                f"📦 123share 文本取件码：{code}",
                f"打开地址：{share_url}\n（2小时内有效{'，阅后即焚' if burn else ''}，点通知打开或复制取件码）",
                group="123share",
                level="timeSensitive",
                click_url=share_url,
                copy_text=code,
            )
            if t_bark is not None:
                t_bark.join(timeout=8.0)
            res = {
                "ok": True,
                "mode": "123share:text",
                "code": code,
                "share_url": share_url,
                "burn": bool(burn),
                "elapsed_sec": elapsed,
                "bark_sent": bool(bark_st["sent"]),
            }
            if bark_st["error"] and bark_url:
                res["bark_error"] = bark_st["error"]
            return res

        if file_path is None or not file_path.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")
        file_size = file_path.stat().st_size
        if file_size > 100 * 1024 * 1024:
            raise ValueError(f"123share.cn supports files up to 100 MB (got {file_size / (1024 * 1024):.2f} MB)")

        boundary = f"----WeType123Share{secrets.token_hex(12)}"
        mime = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        safe_name = file_path.name.replace('"', "'")
        part1 = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
            f"Content-Type: {mime}\r\n\r\n"
        ).encode("utf-8")
        part2 = (
            f"\r\n--{boundary}\r\n"
            f'Content-Disposition: form-data; name="burn"\r\n\r\n'
            f"{'true' if burn else 'false'}\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        total_len = len(part1) + file_size + len(part2)

        conn.putrequest("POST", "/api/share/file")
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(total_len))
        conn.putheader("User-Agent", "Mozilla/5.0")
        conn.endheaders()
        conn.send(part1)
        sent = 0
        last_log = t0 - 10.0
        with open(file_path, "rb") as fp:
            while True:
                chunk = fp.read(512 * 1024)
                if not chunk:
                    break
                conn.send(chunk)
                sent += len(chunk)
                now = time.perf_counter()
                if (now - last_log) >= 1.5 or sent >= file_size:
                    last_log = now
                    el = max(now - t0, 1e-4)
                    print(
                        f"[123share] Upload: {sent / (1024 * 1024):.2f} / {file_size / (1024 * 1024):.2f} MB ({(sent / (1024 * 1024)) / el:.2f} MB/s)",
                        file=sys.stderr,
                        flush=True,
                    )
        conn.send(part2)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        if resp.status != 200:
            raise RuntimeError(f"123share file upload failed (HTTP {resp.status}): {raw}")
        data = json.loads(raw)
        code = str(data.get("code", "")).strip()
        if not code:
            raise RuntimeError(f"123share returned no pickup code: {data}")
        share_url = f"{scheme}://{SHARE_123_HOST}/?code={code}"
        download_url = f"{scheme}://{SHARE_123_HOST}/api/download/{code}"
        elapsed = max(time.perf_counter() - t0, 1e-4)
        speed = round((file_size / (1024 * 1024)) / elapsed, 2)
        t_bark, bark_st = _notify_bark_async(
            bark_url,
            f"📦 123share 取件码：{code}",
            f"{file_path.name} ({file_size / (1024 * 1024):.2f} MB)\n直链下载：{download_url}\n（2小时有效{'，阅后即焚' if burn else ''}，点击通知直接下载）",
            group="123share",
            level="timeSensitive",
            click_url=download_url,
            copy_text=code,
        )
        if t_bark is not None:
            t_bark.join(timeout=8.0)
        res = {
            "ok": True,
            "mode": "123share:file",
            "code": code,
            "share_url": share_url,
            "download_url": download_url,
            "burn": bool(burn),
            "file": str(file_path.resolve()),
            "size_bytes": file_size,
            "elapsed_sec": round(elapsed, 2),
            "speed_mbps": speed,
            "bark_sent": bool(bark_st["sent"]),
        }
        if bark_st["error"] and bark_url:
            res["bark_error"] = bark_st["error"]
        return res
    finally:
        conn.close()


def share_123share_get(code: str, out_path: Path | None = None) -> dict:
    """Retrieve text or download file from 123share.cn using a 4-digit pickup code."""
    import http.client
    import urllib.parse

    clean_code = code.strip()
    if not clean_code:
        raise ValueError("Pickup code cannot be empty")
    t0 = time.perf_counter()
    scheme = "https"
    conn = http.client.HTTPSConnection(SHARE_123_HOST, timeout=60)
    try:
        conn.request("GET", f"/api/get/{urllib.parse.quote(clean_code)}", headers={"User-Agent": "Mozilla/5.0"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        if resp.status != 200:
            raise RuntimeError(f"123share get failed (HTTP {resp.status}): {raw}")
        data = json.loads(raw)
    finally:
        conn.close()

    if data.get("type") == "text" or (("content" in data or "text" in data) and not data.get("downloadUrl")):
        return {
            "ok": True,
            "mode": "123share:text",
            "code": clean_code,
            "text": data.get("content", data.get("text", "")),
            "burn": bool(data.get("burn", False)),
        }

    dl_url = str(data.get("downloadUrl", "")).strip()
    if not dl_url:
        raise RuntimeError(f"123share returned no downloadUrl: {data}")
    if dl_url.startswith("/"):
        dl_url = f"{scheme}://{SHARE_123_HOST}{dl_url}"

    orig_name = str(data.get("filename") or data.get("fileName") or Path(urllib.parse.urlparse(dl_url).path).name or f"123share_{clean_code}.bin")
    orig_name = urllib.parse.unquote(orig_name)
    if out_path is None:
        dest = Path.cwd() / orig_name
    elif out_path.is_dir():
        dest = out_path / orig_name
    else:
        dest = out_path
    dest.parent.mkdir(parents=True, exist_ok=True)

    req = urllib.request.Request(dl_url, headers={"User-Agent": "Mozilla/5.0"})
    dl_bytes = 0
    with urllib.request.urlopen(req, timeout=180) as r, open(dest, "wb") as fp:
        while True:
            chunk = r.read(512 * 1024)
            if not chunk:
                break
            fp.write(chunk)
            dl_bytes += len(chunk)
    elapsed = max(time.perf_counter() - t0, 1e-4)
    return {
        "ok": True,
        "mode": "123share:file",
        "code": clean_code,
        "file": str(dest.resolve()),
        "size_bytes": dl_bytes,
        "elapsed_sec": round(elapsed, 2),
        "speed_mbps": round((dl_bytes / (1024 * 1024)) / elapsed, 2),
        "burn": bool(data.get("burn", False)),
    }


# ---------------------------------------------------------------------------
# 9. CLI Entrypoint
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="WeType Cross-Device Sender (Text / Image / Native WXP2P File / 123share)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("devices", help="List paired WeType devices")

    p_text = sub.add_parser("text", help="Send text to paired devices (cloud)")
    p_text.add_argument("content", help="Text content to send")

    p_img = sub.add_parser("image", help="Send image (PNG/JPEG <=16MiB) via cloud COS")
    p_img.add_argument("path", help="Image file path")

    p_file = sub.add_parser("file", help="Send any file via native WeType (mTLS gRPC / WXP2P LAN/WAN/Relay)")
    p_file.add_argument("path", help="File path to send")
    p_file.add_argument("--peer", required=True, help="Target device name or UIN")
    p_file.add_argument("--capabilities", type=int, default=6, help="Capabilities bitmask (default: 6)")
    p_file.add_argument("--timeout", type=int, default=90, help="Timeout seconds (default: 90)")
    p_file.add_argument("--bark-url", default="", help="Optional Bark webhook URL (disabled by default; Bark is only enabled by default for 123share)")
    p_file.add_argument("--no-bark", action="store_true", help="Disable Bark push notifications for this transfer")
    p_file.add_argument("--verbose", "-v", action="store_true", help="Print verbose Flurry/signaling logs")

    p_share = sub.add_parser("share", help="Upload file (<=100MB) or text to 123share.cn -> 4-digit pickup code + Bark push")
    p_share.add_argument("target", help="File path to upload (or text string when --text is set)")
    p_share.add_argument("--text", action="store_true", help="Treat target as plain text instead of a file path")
    p_share.add_argument("--burn", action="store_true", help="Burn after reading / first download")
    p_share.add_argument("--bark-url", default=_resolve_default_bark_url(), help="Optional Bark webhook URL (auto-reads WETYPE_BARK_URL from env or HKCU\\Environment)")
    p_share.add_argument("--no-bark", action="store_true", help="Disable Bark push notifications")

    p_get = sub.add_parser("share-get", help="Retrieve text or download file from 123share.cn by 4-digit pickup code")
    p_get.add_argument("code", help="4-digit pickup code from 123share.cn")
    p_get.add_argument("--out", default="", help="Output directory or file path (default: current directory)")

    args = parser.parse_args()

    if args.cmd == "devices":
        sess = WeTypeSession()
        sess.connect()
        devs = sess.get_group_devices()
        print(json.dumps({"local": {"name": sess.device_name, "uin": sess.uin}, "devices": devs}, ensure_ascii=False, indent=2))
    elif args.cmd == "text":
        res = subprocess.run(["wxc.cmd", "send", "--text", args.content, "--json"], capture_output=True, text=True)
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        sys.exit(res.returncode)
    elif args.cmd == "image":
        res = subprocess.run(["wxc.cmd", "send", args.path, "--json"], capture_output=True, text=True)
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        sys.exit(res.returncode)
    elif args.cmd == "file":
        active_bark = "" if args.no_bark else (args.bark_url or "")
        result = send_file_wxp2p(
            Path(args.path),
            args.peer,
            capabilities=args.capabilities,
            timeout_sec=args.timeout,
            verbose=args.verbose,
            bark_url=active_bark,
        )
        if active_bark and result.get("ok"):
            sz_mb = result.get("size_bytes", 0) / (1024 * 1024)
            _notify_bark_async(
                active_bark,
                f"✅ 传输完成：{Path(args.path).name}",
                f"{sz_mb:.2f} MB | {result.get('mode', '')} | {result.get('elapsed_sec', 0)}s ({result.get('speed_mbps', 0)} MB/s)",
            )
            time.sleep(0.4)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.cmd == "share":
        active_bark = "" if args.no_bark else (args.bark_url or "")
        if args.text:
            result = share_123share_upload(text=args.target, burn=args.burn, bark_url=active_bark)
        else:
            result = share_123share_upload(file_path=Path(args.target), burn=args.burn, bark_url=active_bark)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.cmd == "share-get":
        out_p = Path(args.out) if args.out else None
        result = share_123share_get(args.code, out_path=out_p)
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
