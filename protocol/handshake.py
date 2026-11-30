"""Two-frame ML-KEM-768 key exchange used by the prototype."""

from __future__ import annotations

from hashlib import sha256
import socket
from time import perf_counter_ns

from crypto_engine.kdf import keys_from_secret
from crypto_engine.kem import decaps, encaps, keygen
from protocol.trace import Trace, elapsed_ms, frame_fields, preview
from protocol.transport import recv_frame, send_frame

VARIANT = "ML-KEM-768"


def _derive(secret: bytes, trace: Trace | None) -> tuple[bytes, bytes]:
    start = perf_counter_ns()
    keys = keys_from_secret(secret)
    if trace:
        trace.emit("hkdf", status="ok", algorithm="HKDF-SHA512", milliseconds=elapsed_ms(start),
                   c2s_key_bytes=len(keys[0]), s2c_key_bytes=len(keys[1]))
    return keys


def server_handshake(sock: socket.socket, trace: Trace | None = None) -> tuple[bytes, bytes]:
    """Send a fresh public key and derive keys from the received ciphertext."""
    start = perf_counter_ns()
    public, private = keygen()
    if trace:
        duration = elapsed_ms(start)
        trace.session = sha256(public).hexdigest()
        trace.emit("keygen", status="ok", algorithm=VARIANT, public_key_bytes=len(public),
                   fingerprint_sha256=trace.session, milliseconds=duration)
    start = perf_counter_ns()
    send_frame(sock, public)
    if trace:
        trace.emit("public_sent", status="sendall_ok", direction="s2c",
                   milliseconds=elapsed_ms(start), **frame_fields(public))
    kem_ct = recv_frame(sock)
    start = perf_counter_ns()
    secret = decaps(private, kem_ct)
    if trace:
        trace.emit("decaps", status="operation_completed", algorithm=VARIANT, direction="c2s",
                   kem_ciphertext_bytes=len(kem_ct), kem_ciphertext_hex=preview(kem_ct),
                   shared_secret_bytes=len(secret), milliseconds=elapsed_ms(start), **frame_fields(kem_ct))
    return _derive(secret, trace)


def client_handshake(sock: socket.socket, trace: Trace | None = None) -> tuple[bytes, bytes]:
    """Encapsulate to the received key and send the KEM ciphertext."""
    public = recv_frame(sock)
    if trace:
        trace.session = sha256(public).hexdigest()
        trace.emit("public_received", status="ok", direction="s2c", public_key_bytes=len(public),
                   fingerprint_sha256=trace.session, **frame_fields(public))
    start = perf_counter_ns()
    kem_ct, secret = encaps(public)
    if trace:
        trace.emit("encaps", status="ok", algorithm=VARIANT, kem_ciphertext_bytes=len(kem_ct),
                   kem_ciphertext_hex=preview(kem_ct), shared_secret_bytes=len(secret),
                   milliseconds=elapsed_ms(start))
    start = perf_counter_ns()
    send_frame(sock, kem_ct)
    if trace:
        trace.emit("kem_sent", status="sendall_ok", direction="c2s",
                   milliseconds=elapsed_ms(start), **frame_fields(kem_ct))
    return _derive(secret, trace)
