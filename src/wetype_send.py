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
def get_local_lan_ips() -> list[str]:
    ips = []
    try:
        for res in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = res[4][0]
            if not ip.startswith(("127.", "169.254.", "198.18.", "198.19.", "100.")):
                if ip not in ips:
                    ips.append(ip)
    except Exception:
        pass
    return ips or ["127.0.0.1"]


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
    """Sort peer LAN endpoints: real private LAN IPs first, then Tailscale, skipping fake/unspecified IPs."""
    def _rank(ip: str) -> int:
        if ip.startswith(("192.168.", "10.")):
            return 0
        if ip.startswith("172."):
            try:
                second = int(ip.split(".")[1])
                if 16 <= second <= 31:
                    return 0
            except Exception:
                pass
        if ip.startswith("100."):
            return 1
        if ":" in ip and not ip.startswith("fe80"):
            return 2
        return 3

    seen = set()
    eps = []
    for item in lan_list:
        ip = str(item.get("ip", "")).strip()
        port = int(item.get("port", 0) or 0)
        if not ip or port <= 0 or port > 65535:
            continue
        if ip.startswith(("0.", "127.", "169.254.", "198.18.", "198.19.")):
            continue
        if (ip, port) not in seen:
            seen.add((ip, port))
            eps.append((ip, port))
    eps.sort(key=lambda ep: _rank(ep[0]))
    return eps


def _flurry_file_msg(kind: int, info_bytes: bytes | None = None) -> bytes:
    action = pb_varint(1, kind) + (pb_bytes(2, info_bytes) if info_bytes else b"")
    return pb_bytes(1, action)


def send_file_grpc(
    file_path: Path,
    peer_ca: bytes,
    peer_grpc: dict,
    local_cert_pem: bytes,
    local_key_pem: bytes,
    verbose: bool = False,
) -> dict:
    """High-speed LAN gRPC over mTLS/TCP transfer (/flurry.FileService/TransferFiles)."""
    import queue
    import grpc
    import blake3

    server_name = str(peer_grpc.get("server_name", "")).strip()
    lan_list = peer_grpc.get("available_nets", {}).get("lan", [])
    endpoints = _prioritize_lan_endpoints(lan_list)
    if not server_name or not endpoints:
        raise RuntimeError("No usable peer gRPC LAN endpoints")

    # Quick TCP reachability probe before mTLS handshake
    target_ep = None
    for ip, port in endpoints:
        try:
            with socket.create_connection((ip, port), timeout=1.5):
                target_ep = (ip, port)
                break
        except OSError as e:
            if verbose:
                print(f"[grpc] TCP probe {ip}:{port} failed: {e}", file=sys.stderr, flush=True)
    if not target_ep:
        raise RuntimeError(f"All peer gRPC LAN endpoints unreachable: {endpoints}")

    ip, port = target_ep
    addr = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    print(f"[grpc] Connecting mTLS LAN gRPC -> {addr} (sni={server_name})...", file=sys.stderr, flush=True)

    creds = grpc.ssl_channel_credentials(
        root_certificates=peer_ca,
        private_key=local_key_pem,
        certificate_chain=local_cert_pem,
    )
    opts = [
        ("grpc.ssl_target_name_override", server_name),
        ("grpc.enable_http_proxy", 0),
        ("grpc.max_send_message_length", 16 * 1024 * 1024),
        ("grpc.max_receive_message_length", 16 * 1024 * 1024),
    ]
    channel = grpc.secure_channel(addr, creds, options=opts)
    try:
        grpc.channel_ready_future(channel).result(timeout=5.0)
        file_size = file_path.stat().st_size
        block_size = 2 * 1024 * 1024

        # Compute BLAKE3 file ID (64-char hex)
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

        t_start = time.perf_counter()
        last_log = t_start - 10.0

        # 1. Native control init (kind=100) + File metadata (kind=1)
        send_q.put(_flurry_file_msg(100))
        send_q.put(_flurry_file_msg(1, info_bytes) + pb_varint(6, 0))

        # 2. Stream 2 MiB chunks and await range ACK (kind=5), handling control (kind=200)
        offset = 0
        with open(file_path, "rb") as f:
            while True:
                data = f.read(block_size)
                start = offset
                end = start + len(data)
                chunk = (
                    _flurry_file_msg(2, info_bytes)
                    + pb_bytes(2, data)
                    + pb_varint(3, start)
                    + pb_varint(4, end)
                    + pb_varint(6, 1)
                )
                send_q.put(chunk)

                while True:
                    raw_resp = next(responses)
                    msg = pb_decode(raw_resp)
                    act_raw = pb_first(msg, 1)
                    if not act_raw:
                        raise RuntimeError("Missing Action in gRPC FileChunk response")
                    act = pb_decode(act_raw)
                    kind = pb_first(act, 1, 0)
                    if kind == 200:
                        f8 = pb_first(msg, 8)
                        if f8 is not None:
                            send_q.put(_flurry_file_msg(5) + pb_bytes(8, f8))
                        biz = pb_first(msg, 5)
                        if biz:
                            env = pb_decode(biz)
                            if pb_first(env, 1, 0) == 1001:
                                raise RuntimeError("Peer disconnected during gRPC transfer")
                        continue
                    elif kind == 4:
                        raise RuntimeError("Peer canceled gRPC download")
                    elif kind == 5:
                        r_start = pb_first(msg, 3, -1)
                        r_end = pb_first(msg, 4, -1)
                        if r_start != start or r_end != end:
                            raise RuntimeError(f"Unexpected range ACK: got {r_start}..{r_end}, expected {start}..{end}")
                        break
                    else:
                        if verbose:
                            print(f"[grpc] Ignored action kind={kind}", file=sys.stderr, flush=True)

                offset = end
                now = time.perf_counter()
                if verbose or (now - last_log) >= 1.0 or offset >= file_size:
                    last_log = now
                    el = max(now - t_start, 1e-4)
                    mb_done = offset / (1024 * 1024)
                    mb_tot = file_size / (1024 * 1024)
                    pct = (offset * 100.0 / file_size) if file_size else 100.0
                    print(
                        f"[grpc] Progress: {mb_done:.2f} / {mb_tot:.2f} MB ({pct:.1f}%, {mb_done / el:.2f} MB/s, ep={addr})",
                        file=sys.stderr,
                        flush=True,
                    )
                if offset >= file_size:
                    break

        send_q.put(None)
        elapsed = time.perf_counter() - t_start
        speed = (file_size / (1024 * 1024)) / max(elapsed, 1e-4)
        print(f"[grpc] Transfer complete in {elapsed:.2f}s ({speed:.2f} MB/s)", file=sys.stderr, flush=True)
        return {
            "endpoint": addr,
            "elapsed_sec": round(elapsed, 2),
            "speed_mbps": round(speed, 2),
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
    wait_sec: float = 6.0,
    verbose: bool = False,
) -> dict:
    """Start local mTLS gRPC server and publish our LAN ip:port via cmd 74 so mobile/hotspot peers connect to us."""
    import concurrent.futures
    import threading
    import grpc
    import blake3

    lan_ips = [ip for ip in get_local_lan_ips() if not ip.startswith("127.")]
    if not lan_ips or not srv_key or not srv_cert or not server_name:
        raise RuntimeError("Local LAN IP or server mTLS credentials unavailable")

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

    connected_ev = threading.Event()
    done_ev = threading.Event()
    result_box: dict = {}
    error_box: list[Exception] = []

    def handle_transfer(req_iter, context):
        peer_addr = context.peer()
        print(f"[grpc-srv] Peer connected over LAN TCP: {peer_addr}!", file=sys.stderr, flush=True)
        connected_ev.set()
        t_start = time.perf_counter()
        last_log = t_start - 10.0
        try:
            yield _flurry_file_msg(100)
            yield _flurry_file_msg(1, info_bytes) + pb_varint(6, 0)

            offset = 0
            with open(file_path, "rb") as f:
                while True:
                    data = f.read(block_size)
                    start = offset
                    end = start + len(data)
                    yield (
                        _flurry_file_msg(2, info_bytes)
                        + pb_bytes(2, data)
                        + pb_varint(3, start)
                        + pb_varint(4, end)
                        + pb_varint(6, 1)
                    )

                    while True:
                        raw_resp = next(req_iter)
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
                                yield _flurry_file_msg(5) + pb_bytes(8, f8)
                            biz = pb_first(msg, 5)
                            if biz:
                                env = pb_decode(biz)
                                if pb_first(env, 1, 0) == 1001:
                                    raise RuntimeError("Peer disconnected during gRPC server transfer")
                            continue
                        elif kind == 4:
                            raise RuntimeError("Peer canceled gRPC download")
                        elif kind == 5:
                            r_start = pb_first(msg, 3, -1)
                            r_end = pb_first(msg, 4, -1)
                            if r_start == start and r_end == end:
                                break
                        elif verbose:
                            print(f"[grpc-srv] Ignored action kind={kind}", file=sys.stderr, flush=True)

                    offset = end
                    now = time.perf_counter()
                    if verbose or (now - last_log) >= 1.0 or offset >= file_size:
                        last_log = now
                        el = max(now - t_start, 1e-4)
                        mb_done = offset / (1024 * 1024)
                        mb_tot = file_size / (1024 * 1024)
                        pct = (offset * 100.0 / file_size) if file_size else 100.0
                        print(
                            f"[grpc-srv] Progress: {mb_done:.2f} / {mb_tot:.2f} MB ({pct:.1f}%, {mb_done / el:.2f} MB/s)",
                            file=sys.stderr,
                            flush=True,
                        )
                    if offset >= file_size:
                        break

            elapsed = time.perf_counter() - t_start
            speed = (file_size / (1024 * 1024)) / max(elapsed, 1e-4)
            print(f"[grpc-srv] Transfer complete in {elapsed:.2f}s ({speed:.2f} MB/s)", file=sys.stderr, flush=True)
            result_box["endpoint"] = f"{lan_ips[0]}:{port} <- {peer_addr}"
            result_box["elapsed_sec"] = round(elapsed, 2)
            result_box["speed_mbps"] = round(speed, 2)
        except Exception as e:
            error_box.append(e)
        finally:
            done_ev.set()

    handler = grpc.method_handlers_generic_handler(
        "flurry.FileService",
        {"TransferFiles": grpc.stream_stream_rpc_method_handler(handle_transfer)},
    )
    server = grpc.server(
        concurrent.futures.ThreadPoolExecutor(max_workers=4),
        options=[
            ("grpc.max_receive_message_length", 16 * 1024 * 1024),
            ("grpc.max_send_message_length", 16 * 1024 * 1024),
        ],
    )
    server.add_generic_rpc_handlers((handler,))
    srv_creds = grpc.ssl_server_credentials(
        [(srv_key, srv_cert)],
        root_certificates=peer_ca,
        require_client_auth=True,
    )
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
                    "lan": [{"ip": ip, "port": port} for ip in lan_ips],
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
            f"[grpc-srv] Listening on {lan_ips[0]}:{port} (cmd 74 status={j_status}), waiting {wait_sec:.0f}s for peer...",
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


def send_file_wxp2p(
    file_path: Path,
    peer_query: str,
    capabilities: int = 6,
    timeout_sec: int = 90,
    verbose: bool = False,
) -> dict:
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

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

    # Poll cmd 75: FilePeerRequest until gRPC LAN info and/or dispatch_buf arrives
    deadline = time.time() + timeout_sec
    dispatch_buf = None
    peer_ca = None
    peer_grpc = None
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
            p_grpc_raw = pb_first(peer_info, 6)
            if p_ca:
                peer_ca = p_ca
            if p_grpc_raw:
                try:
                    peer_grpc = json.loads(p_grpc_raw.decode("utf-8", "replace"))
                except Exception:
                    pass
            if verbose:
                lan_cnt = len(peer_grpc.get("available_nets", {}).get("lan", [])) if peer_grpc else 0
                print(
                    f"[signaling] Poll: state={p_state} caps={p_caps} "
                    f"grpc_lan={lan_cnt} resp.dispatch={len(resp_dispatch) if resp_dispatch else 0}B "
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

            has_grpc_lan = bool(peer_ca and peer_grpc and _prioritize_lan_endpoints(peer_grpc.get("available_nets", {}).get("lan", [])))
            if has_grpc_lan:
                break
            if dispatch_buf:
                if grpc_grace_deadline is None:
                    grpc_grace_deadline = time.time() + 1.5
                elif time.time() >= grpc_grace_deadline:
                    break
        elif resp_dispatch:
            dispatch_buf = resp_dispatch
            if grpc_grace_deadline is None:
                grpc_grace_deadline = time.time() + 1.5
            elif time.time() >= grpc_grace_deadline:
                break
        time.sleep(0.35)

    # Fast Path 1: Peer exposed gRPC LAN endpoints -> connect as mTLS gRPC Client
    if peer_ca and peer_grpc and _prioritize_lan_endpoints(peer_grpc.get("available_nets", {}).get("lan", [])):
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

    # Fast Path 2: Peer has no LAN server (e.g. Android/hotspot) -> PC listens as mTLS gRPC Server
    if peer_ca:
        try:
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
                wait_sec=6.0,
                verbose=verbose,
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
# 8. CLI Entrypoint
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="WeType Cross-Device Sender (Text / Image / Native WXP2P File)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("devices", help="List paired WeType devices")

    p_text = sub.add_parser("text", help="Send text to paired devices (cloud)")
    p_text.add_argument("content", help="Text content to send")

    p_img = sub.add_parser("image", help="Send image (PNG/JPEG <=16MiB) via cloud COS")
    p_img.add_argument("path", help="Image file path")

    p_file = sub.add_parser("file", help="Send any file via native WeType WXP2P (LAN/WAN/Relay)")
    p_file.add_argument("path", help="File path to send")
    p_file.add_argument("--peer", required=True, help="Target device name or UIN")
    p_file.add_argument("--capabilities", type=int, default=6, help="Capabilities bitmask (default: 6)")
    p_file.add_argument("--timeout", type=int, default=90, help="Timeout seconds (default: 90)")
    p_file.add_argument("--verbose", "-v", action="store_true", help="Print verbose Flurry/signaling logs")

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
        result = send_file_wxp2p(
            Path(args.path),
            args.peer,
            capabilities=args.capabilities,
            timeout_sec=args.timeout,
            verbose=args.verbose,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
