"""Optional endpoint telemetry for the original interactive chat."""

from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Full, Queue
import socket
import stat
from threading import Event, Thread
from time import perf_counter_ns

DEFAULT_TRACE_DIR = Path("captures/hpqc-monitor")
PREVIEW_BYTES = 24
TAG_BYTES = 16
SERVER_LOG = "server.jsonl"
CLIENT_LOG = "client.jsonl"


def add_trace_arguments(parser) -> None:
    """Register optional telemetry arguments on all chat entry points."""
    parser.add_argument("--trace", action="store_true", help="Simpan event JSONL untuk monitor.py")
    parser.add_argument("--trace-dir", type=Path, default=DEFAULT_TRACE_DIR)
    parser.add_argument("--show-plaintext", action="store_true", help="Sertakan teks sintetis di event demo")


def preview(data: bytes) -> str:
    """Format at most PREVIEW_BYTES, with ellipsis for truncated data."""
    return data[:PREVIEW_BYTES].hex() + ("…" if len(data) > PREVIEW_BYTES else "")


def elapsed_ms(start: int) -> float:
    """Measure elapsed local time since a perf_counter_ns reading."""
    return round((perf_counter_ns() - start) / 1e6, 3)


def frame_fields(payload: bytes) -> dict:
    """Describe the serialized chat frame without copying private material."""
    return {"frame_bytes": len(payload) + 4, "frame_sha256": sha256(payload).hexdigest()}


def aead_fields(payload: bytes) -> dict:
    """Describe the public ciphertext and tag of one AES-GCM frame."""
    ciphertext, tag = payload[:-TAG_BYTES], payload[-TAG_BYTES:]
    return {**frame_fields(payload), "ciphertext_hex": preview(ciphertext),
            "ciphertext_bytes": len(ciphertext), "tag_hex": tag.hex(), "tag_bytes": len(tag)}


class Trace:
    """Write redacted events off the chat threads, dropping them if the sink stalls."""

    def __init__(self, sock: socket.socket, server: bool, directory: Path, show_plaintext: bool):
        self.role = "server" if server else "client"
        self.connection = [sock.getpeername()[:2], sock.getsockname()[:2]] if server else [
            sock.getsockname()[:2], sock.getpeername()[:2]]
        self.session = None
        self.show_plaintext = show_plaintext
        self.path = directory / (SERVER_LOG if server else CLIENT_LOG)
        self.events = Queue(maxsize=256)
        self.stop = Event()
        self.worker = Thread(target=self._write, daemon=True)
        self.worker.start()

    def _write(self) -> None:
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name == "posix" and self.path.parent.stat().st_mode & 0o077:
                return
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            with os.fdopen(os.open(self.path, flags, 0o600), "ab", buffering=0) as log:
                info = os.fstat(log.fileno())
                if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
                    return
                while True:
                    event = self.events.get()
                    if event is None:
                        return
                    log.write((json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n").encode())
        except (OSError, ValueError):
            pass
        finally:
            self.stop.set()

    def emit(self, event: str, **fields) -> None:
        """Enqueue public operation metadata without waiting for disk or a monitor."""
        if not self.stop.is_set():
            try:
                self.events.put_nowait({"event": event, "role": self.role, "connection": self.connection,
                                        "session": self.session, **fields})
            except Full:
                pass

    def close(self) -> None:
        """Give queued events a short opportunity to reach the local file."""
        try:
            self.events.put(None, timeout=0.1)
        except Full:
            return
        self.worker.join(timeout=0.5)


@contextmanager
def trace_session(sock: socket.socket, server: bool, directory: Path | None, plaintext: bool):
    """Bind the optional trace lifecycle to an already connected socket."""
    trace = Trace(sock, server, directory, plaintext) if directory is not None else None
    try:
        yield trace
    except Exception as exc:
        if trace:
            trace.emit("session_error", status="error", error=type(exc).__name__)
        raise
    finally:
        if trace:
            trace.emit("session_closed", status="closed")
            trace.close()
