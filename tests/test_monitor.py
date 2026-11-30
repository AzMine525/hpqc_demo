"""Verify isolated chat output, actual capture correlation and incomplete evidence."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from crypto_engine.aead import MessageCipher
from protocol.handshake import server_handshake
from protocol.monitoring import Monitor, Network
from protocol.tcp_capture import packets
from protocol.trace import aead_fields
from protocol.transport import send_frame
from test_interoperability import Endpoint, TIMEOUT


def pcap_fixture(path: Path) -> list[bytes]:
    """Write synthetic TCP packets with split prefixes, joined PDUs and a retransmission."""
    client, server = 51000, 5050
    headers = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packets = []

    def tcp(source, destination, seq, ack, flags, data=b""):
        src = "192.0.2.1" if source == client else "192.0.2.2"
        dst = "192.0.2.2" if source == client else "192.0.2.1"
        ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(data), 0, 0, 64, 6, 0,
                           socket.inet_aton(src), socket.inet_aton(dst))
        segment = struct.pack("!HHIIBBHHH", source, destination, seq, ack, 0x50, flags, 8192, 0, 0)
        packet = bytes(12) + b"\x08\x00" + ipv4 + segment + data
        packets.append(struct.pack("<IIII", 1000, len(packets) * 100, len(packet), len(packet)) + packet)

    def frame(payload):
        return struct.pack("!I", len(payload)) + payload

    tcp(client, server, 100, 0, 0x02)
    tcp(server, client, 200, 101, 0x12)
    tcp(client, server, 101, 201, 0x10)
    public = frame(b"P" * 1184)
    tcp(server, client, 201, 101, 0x18, public[:2])
    tcp(server, client, 203, 101, 0x18, public[2:20])
    tcp(server, client, 221, 101, 0x18, public[20:])
    tcp(server, client, 221, 101, 0x18, public[20:])  # Consistent retransmission.
    combined = frame(b"K" * 1088) + frame(b"A" * 25) + frame(b"B" * 30)
    tcp(client, server, 101, 201 + len(public), 0x18, combined)
    tcp(client, server, 101 + len(combined), 201 + len(public), 0x18, frame(b"C" * 20)[:10])
    tcp(client, server, 111 + len(combined), 201 + len(public), 0x11)
    path.write_bytes(headers + b"".join(packets))
    return [b"A" * 25, b"B" * 30]


class MonitorTests(unittest.TestCase):
    port = 0

    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.directory = Path(root.name)

    def records(self, role):
        return [json.loads(line) for line in (self.directory / f"{role}.jsonl").read_text().splitlines()]

    def endpoint(self, mode, port, *options):
        endpoint = Endpoint("chat.py", mode, "--trace", "--trace-dir", self.directory, *options, port=port)
        self.addCleanup(endpoint.close)
        return endpoint

    def exchange(self, client, server, message):
        client.send(message)
        client.wait_for("[Terkirim]")
        self.assertIn(f"[Pesan diterima]: {message}", server.wait_for("[Pesan diterima]:"))

    def close_chat(self, client, server):
        client.send("/quit")
        self.assertEqual(client.process.wait(timeout=TIMEOUT), 0)
        server.wait_for("Peer menutup koneksi.")
        server.process.stdin.close()
        self.assertEqual(server.process.wait(timeout=TIMEOUT), 0)
        for endpoint in (client, server):
            endpoint.reader.join(TIMEOUT)
            output = "".join(endpoint.output + list(filter(None, endpoint.lines.queue)))
            for banned in ("HPQC REAL-TIME MONITOR", "PHASE", "fingerprint", "ML-KEM", "HKDF",
                           "AES", "ciphertext=", "SESSION SUMMARY", "Ciphertext (hex)"):
                self.assertNotIn(banned, output)

    def test_authentication_failure_is_a_chat_error_and_structured_event(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(TIMEOUT)
            client = self.endpoint("client", listener.getsockname()[1])
            peer, _ = listener.accept()
            with peer:
                _, key = server_handshake(peer)
                client.wait_for("Koneksi chat siap.")
                valid, _ = MessageCipher(key, b"s2c").encrypt("SYNTHETIC", 0)
                altered = valid[:-1] + bytes([valid[-1] ^ 1])
                send_frame(peer, altered)
                client.wait_for("Pesan ditolak / gagal diproses: InvalidTag")
                client.process.stdin.close()
                self.assertEqual(client.process.wait(timeout=TIMEOUT), 0)
        rejected, = [item for item in self.records("client") if item["event"] == "decrypt"]
        self.assertEqual(rejected["authentication"], "failed")
        self.assertEqual(rejected["status"], "rejected")
        self.assertNotIn("plaintext", rejected)

    def test_pcap_dissects_fragmentation_coalescing_and_retransmission(self):
        path = self.directory / "fixture.pcap"
        expected = pcap_fixture(path)
        output, events = [], []
        network = Network(5050, output.append, events.append, full_hex=True)
        with path.open("rb") as capture:
            for packet in packets(capture):
                network.packet(packet)
        network.finish()
        self.assertEqual([event["event"] for event in events], ["public", "kem", "net", "net"],
                         output)
        data = events[2:]
        self.assertEqual([event["frame_sha256"] for event in data], [sha256(item).hexdigest() for item in expected])
        self.assertEqual([event["sequence"] for event in data], [0, 1])
        self.assertEqual([event["tag_hex"] for event in data], [(item[-16:]).hex() for item in expected])
        self.assertEqual(sum("INCOMPLETE" in line for line in output), 1)
        self.assertEqual(len([line for line in output if line.startswith("[NET] TCP")]), 3)

    def test_correlation_requires_matching_session_direction_and_bytes(self):
        output = []
        monitor = Monitor("fixture.pcap", output.append)
        base = dict(session="a" * 64, connection=(("192.0.2.1", 51000), ("192.0.2.2", 5050)), sequence=0)
        monitor.event(dict(**base, event="encrypt", direction="c2s", **aead_fields(b"A" * 25)))
        monitor.event(dict(**base, event="net", direction="s2c", **aead_fields(b"A" * 25)))
        monitor.event(dict(**base, event="net", direction="c2s", **aead_fields(b"B" * 25)))
        monitor.tick(final=True)
        self.assertFalse(any(line.startswith("[MATCH]") for line in output))
        self.assertTrue(any("unmatched" in line for line in output))
        self.assertTrue(any("Pending" in line for line in output))

    @unittest.skipUnless(os.environ.get("HPQC_CAPTURE_INTERFACE") and
                         shutil.which("dumpcap" if os.name == "nt" else "tcpdump"),
                         "set HPQC_CAPTURE_INTERFACE to an authorized loopback device")
    def test_live_monitor_separate_from_chat_and_pcap_persists(self):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", self.port))
            port = reservation.getsockname()[1]
        capture = self.directory / "demo.pcap"
        stop = self.directory / "stop"
        # Deliver KeyboardInterrupt inside the monitor only, also under Windows test runners.
        code = ("import _thread, pathlib, sys, threading, time, monitor\n"
                "stop = pathlib.Path(sys.argv.pop(1))\n"
                "def watch():\n"
                "    while not stop.exists(): time.sleep(0.05)\n"
                "    _thread.interrupt_main()\n"
                "threading.Thread(target=watch, daemon=True).start()\n"
                "raise SystemExit(monitor.main())\n")
        monitor = Endpoint("-c", code, stop, "--interface", os.environ["HPQC_CAPTURE_INTERFACE"],
                           "--trace-dir", self.directory, "--pcap", capture, port=port, chat_options=False)
        self.addCleanup(monitor.close)
        monitor.wait_for("Capture siap")

        for session_index in range(2):
            server = self.endpoint("server", port)
            server.wait_for("Menunggu koneksi")
            client = self.endpoint("client", port)
            for endpoint in (client, server):
                endpoint.wait_for("Koneksi chat siap.")
            self.exchange(client, server, "HELLO123")
            self.exchange(server, client, "HALO4567")
            for _ in range(3):
                self.exchange(client, server, "REPEAT")
            monitor.wait_for("PHASE 1")
            monitor.wait_for("PHASE 2")
            for _ in range(5):
                monitor.wait_for("decrypt ↔ PCAP")
            if session_index:
                stop.touch()
                self.assertEqual(monitor.process.wait(timeout=TIMEOUT), 0)
                self.exchange(server, client, "AFTER-MONITOR")
            self.close_chat(client, server)
            if not session_index:
                monitor.wait_for("SESSION SUMMARY")

        client_events = self.records("client")
        server_events = self.records("server")
        sessions = {event["session"] for event in client_events}
        self.assertEqual(len(sessions), 2)
        self.assertEqual(sessions, {event["session"] for event in server_events})
        for session in sessions:
            sent = [event for event in client_events if event["event"] == "encrypt" and event["session"] == session]
            self.assertEqual([event["sequence"] for event in sent], [0, 1, 2, 3])
            self.assertEqual(len({event["nonce_hex"] for event in sent}), 4)
            self.assertEqual(len({event["ciphertext_hex"] for event in sent[1:]}), 3)
        for event in client_events + server_events:
            self.assertFalse({"plaintext", "private_key", "shared_secret", "session_key"} & event.keys())
        self.assertNotIn("HELLO123", (self.directory / "client.jsonl").read_text())
        with capture.open("rb") as stream:
            self.assertGreater(len(list(packets(stream))), 20)
        if shutil.which("tshark"):
            replay = subprocess.run(["tshark", "-r", str(capture), "-T", "fields", "-e", "tcp.len"],
                                    check=True, capture_output=True, text=True)
            self.assertGreater(len(replay.stdout.splitlines()), 20)
