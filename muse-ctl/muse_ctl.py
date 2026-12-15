#!/usr/bin/env python3
"""
Muse-side Linux controller CLI for Muse for Windows (v0.2.0).

Zero non-crypto third-party dependencies: uses Python standard library
socket/ssl/struct/hashlib for RFC 6455 WebSocket (`wss://` and loopback `ws://`)
plus `cryptography` for HKDF-SHA256 + AES-256-GCM end-to-end encryption.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:  # pragma: no cover
    print(
        json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "ERR_MISSING_DEP",
                    "message": f"缺少 cryptography 依赖，请先安装: pip install cryptography ({exc})",
                },
            },
            ensure_ascii=False,
        )
    )
    sys.exit(2)


AUTH_HASH_PREFIX = b"muse-auth-v1:"
E2EE_SALT = b"muse-e2ee-salt-v1"
E2EE_INFO = b"muse-e2ee-aes256gcm-v1"
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_PAYLOAD = 24 * 1024 * 1024


class RelayClientError(Exception):
    def __init__(self, code: str, message: str, http_status: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def parse_pairing_token(token: str) -> tuple[str, str]:
    cleaned = token.strip()
    if "." not in cleaned:
        raise RelayClientError(
            "ERR_INVALID_TOKEN",
            "配对令牌格式无效，应为 <relay_key>.<session_token>",
        )
    parts = cleaned.split(".")
    if len(parts) != 2 or not parts[0] or len(parts[1]) < 32:
        raise RelayClientError(
            "ERR_INVALID_TOKEN",
            "配对令牌格式或长度无效，请从 Windows 设置重新复制完整配对令牌",
        )
    return parts[0], parts[1]


def derive_auth_hash(session_token: str) -> str:
    return hashlib.sha256(AUTH_HASH_PREFIX + session_token.encode("utf-8")).hexdigest()


def derive_aes_key(session_token: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=E2EE_SALT,
        info=E2EE_INFO,
    )
    return hkdf.derive(session_token.encode("utf-8"))


def encrypt_envelope(aes_key: bytes, req_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, req_id.encode("utf-8"))
    return {
        "v": 1,
        "id": req_id,
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_envelope(aes_key: bytes, envelope: dict[str, Any]) -> dict[str, Any]:
    if envelope.get("v") != 1:
        raise RelayClientError("ERR_DECRYPT_FAILED", f"不支持的密文信封版本: {envelope.get('v')}")
    req_id = envelope.get("id")
    if not isinstance(req_id, str) or not req_id:
        raise RelayClientError("ERR_DECRYPT_FAILED", "密文信封缺少 id")
    nonce = base64.b64decode(envelope["n"], validate=True)
    ciphertext = base64.b64decode(envelope["c"], validate=True)
    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, req_id.encode("utf-8"))
    return json.loads(plaintext.decode("utf-8"))


def normalize_relay_url(raw_url: str) -> tuple[str, str, int, str, bool]:
    trimmed = raw_url.strip()
    if not trimmed:
        raise RelayClientError("ERR_INVALID_URL", "未提供中转地址 --url（或环境变量 MUSE_RELAY_URL）")
    if "://" not in trimmed:
        trimmed = f"wss://{trimmed}"
    parsed = urlparse(trimmed)
    host = parsed.hostname
    if not host:
        raise RelayClientError("ERR_INVALID_URL", f"中转地址缺少主机名: {raw_url}")

    scheme = parsed.scheme.lower()
    is_loopback = host.lower() in ("127.0.0.1", "localhost", "::1")
    if scheme in ("https", "wss"):
        use_tls = True
        default_port = 443
    elif scheme in ("http", "ws"):
        if not is_loopback:
            raise RelayClientError("ERR_INVALID_URL", "远程中转地址必须使用 wss:// 或 https://")
        use_tls = False
        default_port = 80
    else:
        raise RelayClientError("ERR_INVALID_URL", f"不支持的 URL 协议: {scheme}")

    port = parsed.port or default_port
    path = parsed.path.rstrip("/")
    if not path.endswith("/ws"):
        path = f"{path}/ws" if path else "/ws"

    host_header = f"{host}:{port}" if (parsed.port and port not in (80, 443)) else host
    if ":" in host and not host.startswith("["):
        host_header = f"[{host}]:{port}" if parsed.port else f"[{host}]"

    request_target = urlunparse(("", "", path, "", "role=client", ""))
    return host, host_header, port, request_target, use_tls


class MinimalWebSocket:
    def __init__(self, sock: socket.socket | ssl.SSLSocket, initial_buf: bytes):
        self.sock = sock
        self.buf = bytearray(initial_buf)

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise RelayClientError("ERR_CONNECTION_CLOSED", "WebSocket 连接意外关闭")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _send_frame(self, opcode: int, data: bytes) -> None:
        length = len(data)
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))  # FIN=1
        mask_bit = 0x80
        if length < 126:
            header.append(mask_bit | length)
        elif length < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def send_pong(self, payload: bytes) -> None:
        self._send_frame(0xA, payload)

    def close(self, code: int = 1000, reason: str = "") -> None:
        try:
            payload = struct.pack("!H", code) + reason.encode("utf-8")[:120]
            self._send_frame(0x8, payload)
        except OSError:
            pass
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    def recv_frame(self) -> tuple[int, bytes]:
        msg_opcode: int | None = None
        fragments: list[bytes] = []
        total_len = 0

        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            if length > MAX_WS_PAYLOAD or total_len + length > MAX_WS_PAYLOAD:
                raise RelayClientError("ERR_TOO_LARGE", "收到超过 24 MiB 上限的 WebSocket 帧")
            mask_key = self._read_exact(4) if masked else b""
            payload = self._read_exact(length) if length else b""
            if masked:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

            # Control frames may be interleaved between fragmented data frames
            if opcode >= 0x8:
                return opcode, payload

            if opcode != 0x0:
                msg_opcode = opcode
            elif msg_opcode is None:
                raise RelayClientError("ERR_PROTOCOL", "收到无起始帧的 WebSocket continuation 帧")

            fragments.append(payload)
            total_len += len(payload)
            if fin:
                return msg_opcode, b"".join(fragments)


def connect_ws(
    url: str,
    relay_key: str,
    auth_hash: str,
    timeout: float,
) -> MinimalWebSocket:
    host, host_header, port, request_target, use_tls = normalize_relay_url(url)
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket | ssl.SSLSocket = raw_sock
    if use_tls:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        sock.settimeout(timeout)

    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1(ws_key.encode("ascii") + WS_GUID).digest()
    ).decode("ascii")

    req_lines = [
        f"GET {request_target} HTTP/1.1",
        f"Host: {host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
        f"Authorization: Bearer {relay_key}:{auth_hash}",
        "User-Agent: muse-ctl/0.2.0",
        "",
        "",
    ]
    sock.sendall("\r\n".join(req_lines).encode("ascii"))

    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise RelayClientError("ERR_HANDSHAKE", "中转在 HTTP 握手完成前关闭了连接")
        buf.extend(chunk)
        if len(buf) > 65536:
            sock.close()
            raise RelayClientError("ERR_HANDSHAKE", "中转握手响应头过大")

    sep = buf.index(b"\r\n\r\n")
    raw_head = bytes(buf[:sep]).decode("latin-1")
    leftover = bytes(buf[sep + 4 :])

    lines = raw_head.split("\r\n")
    status_parts = lines[0].split(" ", 2)
    if len(status_parts) < 2 or not status_parts[1].isdigit():
        sock.close()
        raise RelayClientError("ERR_HANDSHAKE", f"无效 HTTP 状态行: {lines[0]}")
    status_code = int(status_parts[1])

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if status_code != 101:
        body_bytes = leftover
        content_len = int(headers.get("content-length", "0") or "0")
        while len(body_bytes) < content_len and len(body_bytes) < 8192:
            try:
                more = sock.recv(4096)
                if not more:
                    break
                body_bytes += more
            except OSError:
                break
        sock.close()
        detail_msg = body_bytes.decode("utf-8", errors="replace").strip()
        err_code = f"HTTP_{status_code}"
        try:
            parsed_err = json.loads(detail_msg)
            if isinstance(parsed_err, dict):
                err_code = str(parsed_err.get("code") or err_code)
                detail_msg = str(parsed_err.get("error") or detail_msg)
        except json.JSONDecodeError:
            pass
        raise RelayClientError(err_code, detail_msg or f"握手失败 HTTP {status_code}", status_code)

    if headers.get("sec-websocket-accept") != expected_accept:
        sock.close()
        raise RelayClientError("ERR_HANDSHAKE", "中转返回的 Sec-WebSocket-Accept 校验失败")

    return MinimalWebSocket(sock, leftover)


def execute_remote_command(
    url: str,
    token: str,
    op: str,
    params: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    relay_key, session_token = parse_pairing_token(token)
    auth_hash = derive_auth_hash(session_token)
    aes_key = derive_aes_key(session_token)

    ws = connect_ws(url, relay_key, auth_hash, timeout=timeout)
    try:
        req_id = secrets.token_hex(12)
        envelope = encrypt_envelope(aes_key, req_id, {"id": req_id, "op": op, "params": params})
        ws.send_text(json.dumps(envelope, separators=(",", ":")))

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RelayClientError("ERR_TIMEOUT", f"等待指令 {op} 返回超时（{timeout}s）")
            ws.sock.settimeout(remaining)
            opcode, payload = ws.recv_frame()
            if opcode == 0x9:  # Ping
                ws.send_pong(payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1000
                reason = payload[2:].decode("utf-8", errors="replace") if len(payload) > 2 else ""
                err_code = f"WS_CLOSE_{code}"
                if code == 4401:
                    err_code = "TOKEN_ROTATED"
                elif code in (4503, 4000):
                    err_code = "AGENT_DISCONNECTED"
                raise RelayClientError(err_code, reason or f"连接被中转关闭 ({code})")
            if opcode != 0x1:
                continue

            text = payload.decode("utf-8", errors="strict")
            if text in ("pong", "ping"):
                continue
            incoming = json.loads(text)
            if not isinstance(incoming, dict) or incoming.get("id") != req_id:
                continue
            resp = decrypt_envelope(aes_key, incoming)
            return resp
    finally:
        ws.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Muse-side Linux controller for Muse for Windows (E2EE over Cloudflare Relay)"
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("MUSE_RELAY_URL", ""),
        help="中转地址（如 wss://muse-control-relay.xxx.workers.dev），也可读环境变量 MUSE_RELAY_URL",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("MUSE_RELAY_TOKEN", ""),
        help="Windows 设置里复制的配对令牌（<relay_key>.<session_token>），也可读 MUSE_RELAY_TOKEN",
    )
    parser.add_argument("--op", required=True, help="指令名，例如 screenshot / window_maximize / fs_read_text")
    parser.add_argument("--params", default="{}", help="JSON 对象格式的指令参数（默认 {}）")
    parser.add_argument("--params-file", default="", help="从 JSON 文件读取参数（优先级高于 --params）")
    parser.add_argument("--out", default="", help="若指令返回 screenshot PNG，保存到此文件路径")
    parser.add_argument("--keep-base64", action="store_true", help="配合 --out 时保留 stdout 中的 image_base64 字段")
    parser.add_argument("--timeout", type=float, default=30.0, help="超时秒数（默认 30）")

    args = parser.parse_args()

    try:
        if args.params_file:
            params = json.loads(Path(args.params_file).read_text(encoding="utf-8"))
        else:
            params = json.loads(args.params)
        if not isinstance(params, dict):
            raise RelayClientError("ERR_INVALID_PARAMS", "--params 必须是 JSON 对象 ({...})")

        resp = execute_remote_command(
            url=args.url,
            token=args.token,
            op=args.op,
            params=params,
            timeout=args.timeout,
        )

        if args.out and resp.get("ok") and isinstance(resp.get("data"), dict):
            b64 = resp["data"].get("image_base64")
            if isinstance(b64, str) and b64:
                img_bytes = base64.b64decode(b64)
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(img_bytes)
                resp["data"]["saved_to"] = str(out_path.resolve())
                resp["data"]["image_bytes"] = len(img_bytes)
                if not args.keep_base64:
                    resp["data"].pop("image_base64", None)

        print(json.dumps(resp, ensure_ascii=False, indent=2))
        return 0 if resp.get("ok") else 1

    except RelayClientError as exc:
        out = {
            "ok": False,
            "error": {
                "code": exc.code,
                "message": exc.message,
                **({"http_status": exc.http_status} if exc.http_status is not None else {}),
            },
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 2
    except json.JSONDecodeError as exc:
        print(
            json.dumps(
                {"ok": False, "error": {"code": "ERR_INVALID_JSON", "message": str(exc)}},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 2
    except Exception as exc:  # pragma: no cover
        print(
            json.dumps(
                {"ok": False, "error": {"code": "ERR_CLIENT_EXCEPTION", "message": str(exc)}},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
