from __future__ import annotations

import json
from pathlib import Path
import re
import socket
import struct
import sys
import threading
from typing import Any, BinaryIO

from core.paths import resolve_project_path

CHROME_EXTENSION_ID_RE = re.compile(r"^[a-p]{32}$")
NATIVE_HOST_NAME_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)+$")
MAX_NATIVE_FRAME_BYTES = 262144  # 256 KB hard ceiling
ALLOWED_NATIVE_COMMANDS = frozenset(
    {
        "ping",
        "whatsapp.search_chats",
        "whatsapp.fill_draft",
        "whatsapp.list_group_media",
        "whatsapp.download_group_media_item",
        "whatsapp.download_group_media",
        "whatsapp.attach_file_draft",
        "gmail.search",
        "ai_chat.get_active_conversation",
        "ai_chat.list_conversations",
        "ai_chat.open_app",
        "ai_chat.start_new_chat",
        "ai_chat.open_conversation",
        "ai_chat.submit_prompt",
        "ai_chat.wait_for_completion",
        "ai_chat.verify_message_present",
        "ai_chat.inspect_dom",
    }
)


def validate_chrome_extension_id(ext_id: str) -> str:
    """Strictly validate a 32-char Chrome extension ID (lowercase a-p, zero wildcards)."""
    cleaned = str(ext_id or "").strip()
    if not CHROME_EXTENSION_ID_RE.match(cleaned):
        raise ValueError(
            "Invalid Chrome extension ID: must be exactly 32 lowercase characters in [a-p] "
            "(no wildcards, paths, or multiple origins)."
        )
    return cleaned


def validate_native_host_name(host_name: str) -> str:
    cleaned = str(host_name or "").strip().lower()
    if not NATIVE_HOST_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid Chrome native messaging host name: '{cleaned}'")
    return cleaned


def build_native_host_manifest(
    host_name: str,
    executable_path: str | Path,
    extension_id: str,
    description: str = "Local OS Agent Browser Bridge (Draft-Only WhatsApp Web & Read-Only Gmail Web)",
) -> dict[str, Any]:
    """Generate a Chrome Native Messaging manifest locked to ONE exact extension ID."""
    safe_name = validate_native_host_name(host_name)
    safe_ext_id = validate_chrome_extension_id(extension_id)
    exe_str = str(Path(executable_path).resolve())
    return {
        "name": safe_name,
        "description": description,
        "path": exe_str,
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{safe_ext_id}/"],
    }


def read_native_message(
    stream: BinaryIO,
    max_bytes: int = MAX_NATIVE_FRAME_BYTES,
) -> dict[str, Any] | None:
    """Read one length-prefixed Chrome Native Messaging JSON frame (DoS-bounded)."""
    header = stream.read(4)
    if not header:
        return None
    if len(header) < 4:
        raise ValueError("Truncated Native Messaging length header.")
    (length,) = struct.unpack("<I", header)
    if length == 0 or length > max_bytes:
        raise ValueError(
            f"Blocked Native Messaging frame of size {length} bytes (cap={max_bytes})."
        )
    body = stream.read(length)
    if len(body) != length:
        raise ValueError("Truncated Native Messaging payload.")
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Native Messaging payload must be a JSON object.")
    return obj


def write_native_message(
    stream: BinaryIO,
    payload: dict[str, Any],
    max_bytes: int = MAX_NATIVE_FRAME_BYTES,
) -> None:
    """Write one length-prefixed Chrome Native Messaging JSON frame."""
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(
            f"Refused to send Native Messaging frame of size {len(encoded)} bytes (cap={max_bytes})."
        )
    stream.write(struct.pack("<I", len(encoded)))
    stream.write(encoded)
    stream.flush()


def _send_tcp_frame(sock: socket.socket, payload: dict[str, Any], max_bytes: int = MAX_NATIVE_FRAME_BYTES) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError("TCP bridge frame exceeds max_bytes.")
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b""
        buf.extend(chunk)
    return bytes(buf)


def _recv_tcp_frame(sock: socket.socket, max_bytes: int = MAX_NATIVE_FRAME_BYTES) -> dict[str, Any] | None:
    hdr = _recv_exact(sock, 4)
    if not hdr:
        return None
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > max_bytes:
        raise ValueError(f"Blocked oversized TCP bridge frame ({length} > {max_bytes}).")
    body = _recv_exact(sock, length)
    if len(body) != length:
        return None
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("TCP bridge payload must be a JSON object.")
    return obj


def run_native_host_relay(
    token_file: str | Path = "data/bridge_token.json",
    stdin_stream: BinaryIO | None = None,
    stdout_stream: BinaryIO | None = None,
) -> int:
    """Relay frames between Chrome Native Messaging stdio and the authenticated loopback daemon."""
    in_bin = stdin_stream or sys.stdin.buffer
    out_bin = stdout_stream or sys.stdout.buffer

    tpath = resolve_project_path(token_file)
    if not tpath.exists():
        write_native_message(
            out_bin,
            {"type": "error", "error": "Local OS Agent daemon is not running (missing bridge token)."},
        )
        return 1

    meta = json.loads(tpath.read_text(encoding="utf-8"))
    host = str(meta.get("host", "127.0.0.1")).strip()
    if host != "127.0.0.1":
        raise ValueError(f"Refused non-loopback bridge target host: '{host}'")
    port = int(meta["port"])
    token = str(meta["token"])
    max_bytes = int(meta.get("max_frame_bytes", MAX_NATIVE_FRAME_BYTES))

    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    sock.settimeout(None)
    stop_event = threading.Event()
    write_lock = threading.Lock()

    try:
        # Authenticate to the local daemon bridge
        _send_tcp_frame(sock, {"type": "auth", "token": token}, max_bytes=max_bytes)
        ack = _recv_tcp_frame(sock, max_bytes=max_bytes)
        if not ack or ack.get("type") != "auth_ok":
            write_native_message(out_bin, {"type": "error", "error": "Bridge authentication failed."})
            return 1

        def _daemon_to_chrome() -> None:
            try:
                while not stop_event.is_set():
                    msg = _recv_tcp_frame(sock, max_bytes=max_bytes)
                    if msg is None:
                        break
                    cmd = str(msg.get("cmd") or "")
                    if cmd and cmd not in ALLOWED_NATIVE_COMMANDS:
                        continue
                    with write_lock:
                        write_native_message(out_bin, msg, max_bytes=max_bytes)
            except Exception:
                pass
            finally:
                stop_event.set()

        t = threading.Thread(target=_daemon_to_chrome, name="native-host-rx", daemon=True)
        t.start()

        while not stop_event.is_set():
            msg = read_native_message(in_bin, max_bytes=max_bytes)
            if msg is None:
                break
            _send_tcp_frame(sock, msg, max_bytes=max_bytes)
    finally:
        stop_event.set()
        try:
            sock.close()
        except Exception:
            pass
    return 0


def main() -> None:
    raise SystemExit(run_native_host_relay())


if __name__ == "__main__":
    main()
