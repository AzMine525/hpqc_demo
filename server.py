"""Listen for a single chat client."""

from __future__ import annotations

import argparse
from pathlib import Path
import socket

from config import add_endpoint_arguments
from protocol.session import handle
from protocol.trace import add_trace_arguments, trace_session


def run(host: str, port: int, trace_dir: Path | None = None, show_plaintext: bool = False) -> None:
    """Bind to the requested endpoint and accept one chat session."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(1)
        print(f"Menunggu koneksi pada {host}:{port}...")
        conn, addr = listener.accept()
        print("Client terhubung dari:", addr)
        with conn, trace_session(conn, True, trace_dir, show_plaintext) as trace:
            handle(conn, server=True, trace=trace)


def main() -> None:
    parser = argparse.ArgumentParser(description="HPQC demo dua arah (server)")
    add_endpoint_arguments(parser)
    add_trace_arguments(parser)
    args = parser.parse_args()
    run(args.host, args.port, args.trace_dir if args.trace else None, args.show_plaintext)


if __name__ == "__main__":
    main()
