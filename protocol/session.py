"""Run a single interactive session with independent send and receive counters."""

from __future__ import annotations

import socket
import threading
from time import perf_counter_ns

from cryptography.exceptions import InvalidTag

from crypto_engine.aead import MessageCipher, sequence_nonce
from protocol.handshake import client_handshake, server_handshake
from protocol.trace import Trace, aead_fields, elapsed_ms
from protocol.transport import recv_frame, send_frame


def handle(sock: socket.socket, server: bool, trace: Trace | None = None) -> None:
    """Complete the handshake, exchange chat messages, and close the socket."""
    start = perf_counter_ns()
    if server:
        key_c2s, key_s2c = server_handshake(sock, trace)
        send_key, recv_key = key_s2c, key_c2s
        label_send, label_recv = b"s2c", b"c2s"
    else:
        key_c2s, key_s2c = client_handshake(sock, trace)
        send_key, recv_key = key_c2s, key_s2c
        label_send, label_recv = b"c2s", b"s2c"
    tx = MessageCipher(send_key, label_send)
    rx = MessageCipher(recv_key, label_recv)
    if trace:
        trace.emit("session_ready", status="local_ready", milliseconds=elapsed_ms(start))
    print("Koneksi chat siap.")
    if not server:
        print("Identitas peer perlu diverifikasi melalui jalur tepercaya.")
    stop = threading.Event()

    def receiver() -> None:
        receive_sequence = 0
        try:
            while not stop.is_set():
                payload = recv_frame(sock)
                metadata = {}
                if trace:
                    metadata = dict(direction=label_recv.decode(), sequence=receive_sequence, algorithm="AES-256-GCM",
                                    nonce_hex=sequence_nonce(receive_sequence).hex(), **aead_fields(payload))
                start = perf_counter_ns()
                try:
                    plaintext = rx.decrypt(payload, receive_sequence)
                except InvalidTag:
                    if trace:
                        trace.emit("decrypt", status="rejected", authentication="failed",
                                   milliseconds=elapsed_ms(start), **metadata)
                    raise
                if trace:
                    duration = elapsed_ms(start)
                    if trace.show_plaintext:
                        metadata["plaintext"] = plaintext.decode("utf-8", errors="replace")
                    trace.emit("decrypt", status="ok", authentication="verified",
                               milliseconds=duration, plaintext_bytes=len(plaintext), **metadata)
                print(f"\n[Pesan diterima]: {plaintext.decode('utf-8')}")
                print("Pesan kamu> ", end="", flush=True)
                receive_sequence += 1
        except (EOFError, ConnectionError, OSError):
            if not stop.is_set():
                print("\nPeer menutup koneksi.")
        except Exception as exc:
            detail = f" {exc}" if str(exc) else ""
            print(f"\nPesan ditolak / gagal diproses: {type(exc).__name__}{detail}")
        finally:
            stop.set()

    thread = threading.Thread(target=receiver, daemon=True)
    print("Ketik pesan lalu Enter. Ketik /quit untuk keluar.")
    thread.start()
    send_sequence = 0
    try:
        while not stop.is_set():
            message = input("Pesan kamu> ")
            if message.strip() == "/quit":
                break
            payload, duration = tx.encrypt(message, send_sequence)
            if trace:
                metadata = dict(direction=label_send.decode(), sequence=send_sequence, algorithm="AES-256-GCM",
                                nonce_hex=sequence_nonce(send_sequence).hex(), **aead_fields(payload))
                if trace.show_plaintext:
                    metadata["plaintext"] = message
                trace.emit("encrypt", status="ok", milliseconds=duration,
                           plaintext_bytes=metadata["ciphertext_bytes"], **metadata)
            start = perf_counter_ns()
            try:
                send_frame(sock, payload)
            except (OSError, ValueError):
                if trace:
                    trace.emit("send", status="error", direction=label_send.decode(), sequence=send_sequence)
                raise
            if trace:
                trace.emit("send", status="sendall_ok", direction=label_send.decode(),
                           sequence=send_sequence, milliseconds=elapsed_ms(start))
            print("[Terkirim]")
            send_sequence += 1
    except (EOFError, KeyboardInterrupt):
        pass
    except (OSError, ValueError) as exc:
        print(f"Pesan gagal dikirim ({type(exc).__name__}).")
    finally:
        stop.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
        thread.join(timeout=0.2)
