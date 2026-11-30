"""Connect as the chat client."""

from __future__ import annotations

import argparse
from pathlib import Path
import socket

from config import CONNECT_TIMEOUT, add_endpoint_arguments
from protocol.session import handle
from protocol.trace import add_trace_arguments, trace_session


def run(host: str, port: int, trace_dir: Path | None = None, show_plaintext: bool = False) -> None:
    """Connect to the server and run one chat session."""
    with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT) as sock:
        sock.settimeout(None)
        print(f"Terhubung ke {host}:{port}.")
        with trace_session(sock, False, trace_dir, show_plaintext) as trace:
            handle(sock, server=False, trace=trace)


def main() -> None:
    parser = argparse.ArgumentParser(description="HPQC demo dua arah (client)")
    add_endpoint_arguments(parser)
    add_trace_arguments(parser)
    args = parser.parse_args()
    run(args.host, args.port, args.trace_dir if args.trace else None, args.show_plaintext)


if __name__ == "__main__":
    main()
