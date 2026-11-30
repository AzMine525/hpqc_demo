#!/usr/bin/env python3
"""Run the independent HPQC chat monitor and preserve the captured packets."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import shlex
import signal
import subprocess
import sys
from threading import Event, Thread

from config import DEFAULT_PORT
from protocol.monitoring import Monitor, Network
from protocol.tcp_capture import Packet, packets
from protocol.trace import CLIENT_LOG, DEFAULT_TRACE_DIR, SERVER_LOG


def read_lines(pipe, source: str, events: Queue) -> None:
    """Forward complete child output lines and an EOF marker."""
    with pipe:
        for line in pipe:
            events.put((source, line.decode("utf-8", errors="replace")))
    events.put((source, None))


def follow(path: Path, events: Queue, stop: Event, once: bool = False) -> None:
    """Read a role's append-only JSONL, including files created after startup."""
    while not stop.is_set():
        try:
            with path.open("r", encoding="utf-8") as log:
                while not stop.is_set():
                    offset = log.tell()
                    line = log.readline()
                    if line.endswith("\n"):
                        events.put(("app", line))
                    elif once:
                        return
                    else:
                        log.seek(offset)
                        stop.wait(0.05)
            return
        except FileNotFoundError:
            if once:
                return
            stop.wait(0.05)
        except (OSError, UnicodeError) as exc:
            events.put(("notice", f"{path.name}: {exc}"))
            return


def remote_command(args: argparse.Namespace) -> list[str]:
    """Validate management routing before opening the read-only SSH collector."""
    user, address = args.remote.rsplit("@", 1)
    address = str(ipaddress.IPv4Address(address))
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", user):
        raise ValueError("Gunakan --remote pengguna@IPv4-manajemen.")
    route = subprocess.run(["ip", "-4", "route", "get", address], check=True, capture_output=True,
                           text=True, timeout=5).stdout.split()
    if ("dev" not in route or route[route.index("dev") + 1] != args.management_interface
            or args.management_interface == args.interface):
        raise ValueError(f"Rute SSH ke {address} harus melalui {args.management_interface}, terpisah dari capture.")
    path = shlex.quote(args.remote_log)
    return ["ssh", "-4anT", "-B", args.management_interface, "-p", "22", "-o", f"HostName={address}",
            "-o", "ProxyCommand=none", "-o", "ControlPath=none", "-o", "ClearAllForwardings=yes",
            "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=yes",
            f"{user}@{address}", f"exec tail -n +1 --follow=name --retry -s 0.1 -- {path}"]


def start_thread(target, *args) -> Thread:
    """Run an independent input producer without holding up program exit."""
    thread = Thread(target=target, args=args, daemon=True)
    thread.start()
    return thread


def read_capture(stream, save, events: Queue) -> None:
    """Read packets progressively and save the original records before displaying them."""
    status = 0
    try:
        with stream:
            for packet in packets(stream, save):
                events.put(("net", packet))
    except (OSError, ValueError) as exc:
        events.put(("notice", f"Capture: {exc}"))
        status = 1
    finally:
        if save is not None:
            save.close()
        events.put(("capture_end", status))


def capture_status(pipe, events: Queue) -> None:
    """Expose capture readiness and diagnostics from the capture process only."""
    with pipe:
        for line in pipe:
            status = line.decode("utf-8", errors="replace").strip()
            if status.startswith("tcpdump: listening on") or status == "File: -":
                events.put(("ready", None))
            elif status and not status.startswith("Capturing on "):
                events.put(("capture_status", status))


def capture_command(args: argparse.Namespace) -> list[str]:
    """Select the platform's existing capture executable and limit it to IPv4 chat."""
    filter_expression = f"ip and tcp port {args.port}"
    if os.name == "nt":
        return ["dumpcap", "-F", "pcap", "-q", "-p", "-s", "0", "-i", args.interface,
                "-f", filter_expression, "-w", "-"]
    prefix = ["sudo", "-n"] if args.sudo_capture else []
    return prefix + ["tcpdump", "-nn", "-U", "-p", "-s", "0", "-i", args.interface,
                     "-w", "-", filter_expression]


def stop_process(process: subprocess.Popen | None, is_capture: bool = False) -> None:
    """Stop only a subprocess owned by the monitor, allowing capture to flush."""
    if process is None or process.poll() is not None:
        return
    try:
        if is_capture and os.name == "posix":
            process.send_signal(signal.SIGINT)
        else:
            process.terminate()
        process.wait(timeout=3)
    except (ProcessLookupError, PermissionError):
        pass
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def process_event(source: str, data: str | Packet | None, app: Monitor, net: Network) -> None:
    """Dispatch one input record, keeping invalid telemetry out of the output."""
    try:
        if source in ("app", "ssh") and data is not None:
            app.event(json.loads(data))
        elif source == "net" and data is not None:
            net.packet(data)
        elif source == "ssh":
            print("[UNKNOWN] Kolektor SSH berhenti. Capture dan event lokal tetap berjalan.")
        elif source == "notice":
            print(f"[UNKNOWN] {data}")
        elif source == "capture_status":
            print(f"[NET] {data}")
    except (TypeError, KeyError, ValueError, AttributeError):
        print(f"[UNKNOWN] Record {source} tidak valid.")


def run(args: argparse.Namespace) -> int:
    """Merge event sources on one terminal while their producers run independently."""
    path = args.read_pcap or args.pcap
    events, stop = Queue(), Event()
    app = Monitor(path, show_plaintext=args.show_plaintext)
    net = Network(args.port, print, app.event, args.full_hex)
    capture = ssh = reader = status_reader = ssh_reader = None
    result = 0
    print("HPQC REAL-TIME MONITOR")
    print(f"Debian Client ↔ Ubuntu Server | {args.interface} | TCP {args.port}")
    try:
        ssh_command = remote_command(args) if args.remote else None
        if args.read_pcap:
            for name in (CLIENT_LOG, SERVER_LOG):
                follow(args.trace_dir / name, events, stop, once=True)
            reader = start_thread(read_capture, path.open("rb"), None, events)
        else:
            start_thread(follow, args.trace_dir / CLIENT_LOG, events, stop)
            if ssh_command:
                ssh = subprocess.Popen(ssh_command, stdout=subprocess.PIPE, start_new_session=True)
                ssh_reader = start_thread(read_lines, ssh.stdout, "ssh", events)
            else:
                start_thread(follow, args.trace_dir / SERVER_LOG, events, stop)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            out = os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb")
            try:
                capture = subprocess.Popen(capture_command(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           env={**os.environ, "LC_ALL": "C"})
            except BaseException:
                out.close()
                raise
            reader = start_thread(read_capture, capture.stdout, out, events)
            status_reader = start_thread(capture_status, capture.stderr, events)
        while True:
            try:
                source, data = events.get(timeout=0.1)
            except Empty:
                app.tick()
                continue
            if source == "ready":
                print(f"[NET] Capture siap | {path}", flush=True)
            elif source == "capture_end":
                result = data
                if not args.read_pcap:
                    print("[UNKNOWN] Capture berhenti.")
                    result = result or 1
                break
            else:
                process_event(source, data, app, net)
            app.tick()
    except KeyboardInterrupt:
        print("\nMenutup monitor dan menyimpan capture…")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"[UNKNOWN] Monitor gagal: {exc}")
        result = 1
    finally:
        stop.set()
        stop_process(ssh)
        stop_process(capture, is_capture=True)
        for thread in (reader, status_reader, ssh_reader):
            if thread is not None:
                thread.join(timeout=3)
        while not events.empty():
            process_event(*events.get_nowait(), app, net)
        net.finish()
        app.tick(final=True)
    return result


def main() -> int:
    """Read optional capture and telemetry source settings from the command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", default="enp0s8")
    parser.add_argument("--port", default=DEFAULT_PORT, type=int)
    parser.add_argument("--trace-dir", type=Path, default=DEFAULT_TRACE_DIR)
    parser.add_argument("--pcap", type=Path)
    parser.add_argument("--read-pcap", type=Path, help="Analisis ulang PCAP dan JSONL lokal")
    parser.add_argument("--sudo-capture", action="store_true", help="Gunakan sudo -n hanya untuk tcpdump di Linux")
    parser.add_argument("--remote", help="Akun Ubuntu dan IPv4 manajemen, dalam format pengguna@IPv4")
    parser.add_argument("--remote-log", help="Path absolut server.jsonl pada Ubuntu")
    parser.add_argument("--management-interface", default="enp0s3")
    parser.add_argument("--full-hex", action="store_true", help="Tampilkan seluruh ciphertext dari capture")
    parser.add_argument("--show-plaintext", action="store_true", help="Tampilkan plaintext jika direkam untuk demo")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port harus berada dalam 1–65535.")
    if bool(args.remote) != bool(args.remote_log) or (args.remote_log and not args.remote_log.startswith("/")):
        parser.error("Gunakan --remote bersama --remote-log dengan path absolut.")
    if args.read_pcap and (args.pcap or args.sudo_capture or args.remote):
        parser.error("--read-pcap memakai PCAP dan JSONL lokal.")
    if args.sudo_capture and os.name != "posix":
        parser.error("--sudo-capture tersedia untuk tcpdump di Linux.")
    if args.pcap is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        args.pcap = args.trace_dir / f"hpqc-{stamp}.pcap"
    return run(args)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace", line_buffering=True)
    raise SystemExit(main())
