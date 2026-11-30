"""Interpret HPQC chat frames and correlate independent evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from time import monotonic

from config import MAX_FRAME
from protocol.tcp_capture import Packet, extend_contiguous
from protocol.trace import TAG_BYTES, aead_fields, frame_fields, preview

HANDSHAKE_FIELDS = {"s2c": ("public", 1184), "c2s": ("kem", 1088)}
RETRANSMISSION_HISTORY = 65536
DIRECTION = {"c2s": "Debian → Ubuntu", "s2c": "Ubuntu → Debian"}
HANDSHAKE_LABELS = {
    "keygen": "Server Key Generation", "public_sent": "Public Key Send (sendall)",
    "public_received": "Public Key Received", "encaps": "Client Encapsulation",
    "kem_sent": "KEM Ciphertext Send (sendall)", "decaps": "Server Decapsulation (implicit rejection)",
    "hkdf": "HKDF Directional Key Derivation", "session_ready": "Endpoint Ready",
    "session_error": "Session Error", "session_closed": "Endpoint Closed",
}
MESSAGE_LABELS = {"encrypt": "AES Encryption", "send": "TCP Send (sendall)",
                  "net": "Network Transmission", "decrypt": "AES Decryption"}
ORDER = ("encrypt", "send", "net", "decrypt")


@dataclass
class Direction:
    """Track frame boundaries and captured continuity from the observed SYN."""

    next_seq: int | None = None
    buffer: bytearray = field(default_factory=bytearray)
    parsed: int = 0
    frames: int = 0
    incomplete: bool = False


@dataclass
class Stream:
    """State for one captured TCP connection."""

    index: int
    directions: dict = field(default_factory=lambda: {key: Direction() for key in DIRECTION})
    session: str | None = None
    kem_seen: bool = False
    client_syn: int | None = None
    fin: set = field(default_factory=set)
    closed: bool = False


class Network:
    """Use decoded PDUs only for contiguous, handshaken TCP directions."""

    def __init__(self, port: int, output, event, full_hex: bool):
        self.port = port
        self.output = output
        self.event = event
        self.full_hex = full_hex
        self.streams: dict[tuple, Stream] = {}
        self.next_index = 0

    def packet(self, packet: Packet) -> None:
        """Decode only contiguous application frames from known TCP boundaries."""
        source, destination = packet.source, packet.destination
        if (source[1] == self.port) == (destination[1] == self.port):
            return
        direction = "s2c" if source[1] == self.port else "c2s"
        connection = (destination, source) if direction == "s2c" else (source, destination)
        state = self.streams.get(connection)
        flags, seq, length = packet.flags, packet.sequence, len(packet.payload)
        syn = bool(flags & 0x02)
        client_syn = syn and direction == "c2s" and not flags & 0x10
        if state is None or (client_syn and (state.closed or state.client_syn != seq)):
            if state is not None:
                self._finish_stream(state)
            state = Stream(self.next_index, client_syn=seq if client_syn else None)
            self.next_index += 1
            self.streams[connection] = state
        if state.closed:
            return
        stream = state.index
        flow = state.directions[direction]
        src, dst = f"{source[0]}:{source[1]}", f"{destination[0]}:{destination[1]}"
        if syn and flow.next_seq is None:
            flow.next_seq = (seq + 1) % 2**32
            self.output(f"[NET] TCP {'SYN/ACK' if flags & 0x10 else 'SYN'} #{packet.number} | {src} → {dst}")
        metadata = dict(connection=connection, direction=direction, tcp_stream=stream,
                        packet=packet.number, tcp_payload_bytes=length, source=src, destination=dst)
        if (length or packet.truncated) and not flow.incomplete:
            self._read(state, flow, packet, metadata)
        # Pure ACK stays in the PCAP.
        if flags & 0x05 and not state.closed and (flags & 0x04 or direction not in state.fin):
            label = "RST" if flags & 0x04 else "FIN"
            self.output(f"[NET] TCP {label} #{packet.number} | {src} → {dst}")
            if flow.parsed != len(flow.buffer):
                self._incomplete(flow, stream, direction, "frame parsial saat FIN/RST")
            state.fin.add(direction)
            state.closed = bool(flags & 0x04) or len(state.fin) == 2
            if state.closed and state.session:
                self.event({**metadata, "event": "tcp_closed", "session": state.session})
            if state.closed:
                self._finish_stream(state)

    def _read(self, state: Stream, flow: Direction, packet: Packet, metadata: dict) -> None:
        stream, direction = state.index, metadata["direction"]
        if flow.next_seq is None or state.client_syn is None or packet.truncated:
            self._incomplete(flow, stream, direction, "SYN hilang atau paket terpotong")
            return
        seq = (packet.sequence + bool(packet.flags & 0x02)) % 2**32
        distance = (seq - flow.next_seq + 2**31) % 2**32 - 2**31
        previous = len(flow.buffer)
        if previous + distance < 0 and distance + len(packet.payload) <= 0:
            return  # Late retransmission outside the retained prefix.
        try:
            extend_contiguous(flow.buffer, previous + distance, packet.payload)
        except ValueError:
            self._incomplete(flow, stream, direction, "gap TCP atau retransmisi konflik")
            return
        flow.next_seq = (flow.next_seq + len(flow.buffer) - previous) % 2**32
        while len(flow.buffer) - flow.parsed >= 4:
            begin = flow.parsed + 4
            size = int.from_bytes(flow.buffer[flow.parsed:begin], "big")
            if not TAG_BYTES <= size <= MAX_FRAME:
                self._incomplete(flow, stream, direction, "panjang frame tidak valid")
                return
            if begin + size > len(flow.buffer):
                break
            payload = bytes(flow.buffer[begin:begin + size])
            flow.parsed = begin + size
            if flow.frames == 0:
                self._handshake(state, flow, stream, payload, metadata)
                if flow.incomplete:
                    return
            elif state.session and state.kem_seen:
                fields = aead_fields(payload)
                if self.full_hex:
                    fields["ciphertext_hex"] = payload[:-TAG_BYTES].hex()
                self.event({**metadata, **fields, "event": "net", "session": state.session,
                            "sequence": flow.frames - 1, "algorithm": "AES-256-GCM"})
            else:
                self._incomplete(flow, stream, direction, "handshake tidak lengkap")
                return
            flow.frames += 1
        if flow.parsed > RETRANSMISSION_HISTORY:
            discard = flow.parsed - RETRANSMISSION_HISTORY
            del flow.buffer[:discard]
            flow.parsed -= discard

    def _handshake(self, state: Stream, flow: Direction, stream: int, payload: bytes, metadata: dict) -> None:
        direction = metadata["direction"]
        kind, expected_size = HANDSHAKE_FIELDS[direction]
        if len(payload) != expected_size or (kind == "kem" and state.session is None):
            self._incomplete(flow, stream, direction, "frame pertama tidak sesuai urutan handshake")
            return
        if kind == "public":
            state.session = sha256(payload).hexdigest()
        else:
            state.kem_seen = True
            metadata = {**metadata, "kem_ciphertext_hex": payload.hex() if self.full_hex else preview(payload),
                        "kem_ciphertext_bytes": len(payload)}
        self.event({**metadata, **frame_fields(payload), "event": kind, "session": state.session,
                    "algorithm": "ML-KEM-768"})

    def _incomplete(self, flow: Direction, stream: int, direction: str, reason: str) -> None:
        if not flow.incomplete:
            self.output(f"[UNKNOWN] INCOMPLETE | TCP stream {stream} | {DIRECTION[direction]} | {reason}")
            flow.incomplete = True

    def finish(self) -> None:
        """Flag PDUs that were still partial when capture ended."""
        for stream in self.streams.values():
            self._finish_stream(stream)

    def _finish_stream(self, stream: Stream) -> None:
        for direction, flow in stream.directions.items():
            if flow.parsed != len(flow.buffer):
                self._incomplete(flow, stream.index, direction, "capture berakhir sebelum frame lengkap")
            flow.buffer.clear()
            flow.parsed = 0


@dataclass
class Message:
    """Collect independent observations for a directional sequence."""

    deadline: float
    records: dict = field(default_factory=dict)
    shown: set = field(default_factory=set)
    reported: set = field(default_factory=set)

    def comparison(self, side: str) -> str | None:
        """Compare the digest of the entire captured ciphertext and tag."""
        app, net = self.records.get(side), self.records.get("net")
        if app is None or net is None:
            return None
        return "match" if (app["frame_sha256"], app["frame_bytes"]) == (
            net["frame_sha256"], net["frame_bytes"]) else "unmatched"


@dataclass
class Session:
    """Keep handshake evidence, message records and endpoint lifecycle."""

    handshake: dict = field(default_factory=dict)
    matched: set = field(default_factory=set)
    messages: dict = field(default_factory=dict)
    pending: set = field(default_factory=set)
    phase_two: bool = False
    closed: set = field(default_factory=set)
    summary_at: float | None = None
    summary_printed: bool = False


class Monitor:
    """Render a single console sourced from structured events and real capture."""

    def __init__(self, capture, output=print, show_plaintext: bool = False):
        self.capture = capture
        self.output = output
        self.show_plaintext = show_plaintext
        self.sessions: dict[tuple, Session] = {}

    def event(self, data: dict) -> None:
        """Add an observation to its session using the ephemeral public key and tuple."""
        kind = data["event"]
        sid = data.get("session")
        if not sid:
            if kind == "session_error":
                self.output(f"[APP] Session Error ({data['role']}) | {data['error']}")
            return
        connection = tuple(tuple(endpoint) for endpoint in data["connection"])
        key = (sid, connection)
        if key not in self.sessions:
            self.sessions[key] = Session()
            self.output(f"\nPHASE 1 — ML-KEM HANDSHAKE | Session {sid}")
        session = self.sessions[key]
        if kind == "tcp_closed":
            if not session.summary_printed:
                session.summary_at = monotonic() + 1.5
            return
        if kind in MESSAGE_LABELS:
            identifier = (data["direction"], data["sequence"])
            message = session.messages.setdefault(identifier, Message(monotonic() + 1.5))
            message.records[kind] = data
            session.pending.add(identifier)
            if session.summary_printed:
                session.summary_at = monotonic() + 1.5
                session.summary_printed = False
            if all(event in message.records for event in ORDER):
                self._message(session, sid, identifier, message)
            return
        if kind in ("public", "kem"):
            label = "Public Key Transmission" if kind == "public" else "KEM Ciphertext Transmission"
            self._show("NET", label, data)
        elif kind in HANDSHAKE_LABELS:
            self._show("APP", f"{HANDSHAKE_LABELS[kind]} ({data['role']})", data)
        else:
            return
        session.handshake[kind] = data
        self._match_handshake(session)
        if kind == "session_closed":
            session.closed.add(data["role"])
            if len(session.closed) == 2:
                session.summary_at = monotonic() + 1.5

    def _match_handshake(self, session: Session) -> None:
        for net, app in (("public", "public_sent"), ("public", "public_received"),
                         ("kem", "kem_sent"), ("kem", "decaps")):
            if app in session.matched or not {net, app} <= session.handshake.keys():
                continue
            session.matched.add(app)
            captured, observed = session.handshake[net], session.handshake[app]
            if captured["frame_sha256"] == observed["frame_sha256"]:
                self.output(f"[MATCH] {app} | SHA-256 payload {captured['frame_sha256']}")
            else:
                self.output(f"[UNKNOWN] {app} | unmatched")

    def _show(self, origin: str, label: str, data: dict) -> None:
        self.output(f"[{origin}] {label}")
        fields = {"direction": "Arah", "algorithm": "Algoritme", "status": "Status",
                  "public_key_bytes": "Public key (B)", "fingerprint_sha256": "SHA-256 fingerprint",
                  "kem_ciphertext_bytes": "KEM ciphertext (B)", "kem_ciphertext_hex": "KEM ciphertext (hex)",
                  "shared_secret_bytes": "Shared secret length (B)", "c2s_key_bytes": "AES key c2s (B)",
                  "s2c_key_bytes": "AES key s2c (B)", "plaintext_bytes": "Plaintext length (B)",
                  "nonce_hex": "Nonce (hex)", "ciphertext_hex": "Ciphertext (hex)",
                  "ciphertext_bytes": "Ciphertext length (B)", "tag_hex": "Authentication tag (hex)",
                  "tag_bytes": "Tag length (B)", "frame_bytes": "Frame dengan prefix (B)",
                  "milliseconds": "Durasi lokal (ms)", "authentication": "Authentication",
                  "source": "Source", "destination": "Destination", "tcp_payload_bytes": "TCP payload segmen (B)",
                  "packet": "Nomor paket PCAP", "tcp_stream": "TCP stream", "error": "Error"}
        for key, name in fields.items():
            if key in data:
                value = DIRECTION[data[key]] if key == "direction" else data[key]
                self.output(f"  {name:<24} {value}")
        if self.show_plaintext and "plaintext" in data:
            self.output(f"  {'Plaintext demo':<24} {data['plaintext']!r}")

    def _message(self, session: Session, sid: str, identifier: tuple, message: Message) -> None:
        session.pending.discard(identifier)
        new = message.records.keys() - message.shown
        if not new:
            return
        if not session.phase_two:
            self.output(f"\nPHASE 2 — ENCRYPTED COMMUNICATION | Session {sid}")
            session.phase_two = True
        direction, sequence = identifier
        self.output(f"\nMESSAGE #{sequence + 1:03d} | {DIRECTION[direction]} | seq={sequence} | Session {sid[:16]}")
        for kind in ORDER:
            if kind in new:
                origin = "NET" if kind == "net" else "APP"
                data = message.records[kind]
                self._show(origin, MESSAGE_LABELS[kind], data)
                data.pop("plaintext", None)
                data.pop("ciphertext_hex", None)
                message.shown.add(kind)
        for side in ("encrypt", "decrypt"):
            result = message.comparison(side)
            if result and side not in message.reported:
                message.reported.add(side)
                if result == "match":
                    digest = message.records["net"]["frame_sha256"]
                    self.output(f"[MATCH] Ciphertext + tag | {side} ↔ PCAP | SHA-256 {digest}")
                else:
                    self.output(f"[UNKNOWN] Ciphertext + tag | {side} ↔ PCAP | unmatched")
        missing = set(("encrypt", "net", "decrypt")) - message.records.keys()
        if missing:
            self.output(f"[UNKNOWN] Pending | {', '.join(sorted(missing))}")

    def tick(self, final: bool = False) -> None:
        """Flush incomplete records and summarize completed sessions or monitor exit."""
        now = monotonic()
        for (sid, _), session in self.sessions.items():
            for identifier in tuple(session.pending):
                message = session.messages[identifier]
                if final or now >= message.deadline:
                    self._message(session, sid, identifier, message)
            if final or (session.summary_at is not None and not session.summary_printed and now >= session.summary_at):
                self._summary(sid, session)

    def _summary(self, sid: str, session: Session) -> None:
        if session.summary_printed:
            return
        session.summary_printed = True
        messages = list(session.messages.values())
        sent = sum(msg.records.get("send", {}).get("status") == "sendall_ok" for msg in messages)
        decrypted = sum(msg.records.get("decrypt", {}).get("authentication") == "verified" for msg in messages)
        matched = sum(msg.comparison("encrypt") == "match" for msg in messages)
        unmatched = sum("net" in msg.records and msg.comparison("encrypt") != "match" for msg in messages)
        pending = sum(not {"encrypt", "net", "decrypt"} <= msg.records.keys() for msg in messages)
        failed = sum(msg.records.get("decrypt", {}).get("authentication") == "failed" or
                     msg.records.get("send", {}).get("status") == "error" for msg in messages)
        self.output(f"\nSESSION SUMMARY | {sid}\n  Sendall OK             {sent}\n  Dekripsi terverifikasi {decrypted}"
                    f"\n  Frame cocok pengirim  {matched}\n  Frame belum cocok      {unmatched}"
                    f"\n  Event belum lengkap   {pending}\n  Pesan gagal            {failed}"
                    f"\n  Capture file           {self.capture}")
