#!/usr/bin/env python3
"""
Net Hunter v5 TCP stream reassembly and TLS ClientHello extraction.
Handles TCP retransmissions, overlapping segments, out-of-order
segments, TLS record framing, and fragmented handshake messages.
"""

import time
from scapy.layers.tls.all import TLS, TLSClientHello

from tls_fingerprint import analyze_client_hello


MAX_STREAM_BUFFER = 262144
MAX_RECORD_SIZE = 18432
MAX_FLOWS = 2048
FLOW_TIMEOUT = 300


class FlowState:
    def __init__(self, sequence, now):
        self.next_seq = (sequence) & 0xFFFFFFFF
        self.pending = {}
        self.record_buffer = bytearray()
        self.handshake_buffer = bytearray()
        self.last_seen = now


class TLSStreamInspector:

    def __init__(self):
        self.flows = {}

    @staticmethod
    def _sequence_distance(sequence, expected):
        """Signed TCP sequence distance, accounting for wraparound."""
        value = (sequence - expected) & 0xFFFFFFFF
        if value >= 0x80000000:
            value -= 0x100000000
        return value

    def _cleanup(self, now):
        expired = [
            key for key, state in self.flows.items()
            if now - state.last_seen > FLOW_TIMEOUT
        ]

        for key in expired:
            del self.flows[key]

        while len(self.flows) > MAX_FLOWS:
            oldest = min(
                self.flows,
                key=lambda key: self.flows[key].last_seen
            )
            del self.flows[oldest]

    def _consume_tcp_bytes(self, state, payload):
        state.record_buffer.extend(payload)

        if len(state.record_buffer) > MAX_STREAM_BUFFER:
            state.record_buffer.clear()
            state.handshake_buffer.clear()
            return []

        findings = []

        while len(state.record_buffer) >= 5:

            content_type = state.record_buffer[0]
            major_version = state.record_buffer[1]
            minor_version = state.record_buffer[2]

            record_length = int.from_bytes(
                state.record_buffer[3:5], "big"
            )

            # TLS record framing validation.
            if (
                content_type not in (20, 21, 22, 23)
                or major_version != 3
                or minor_version not in (0, 1, 2, 3, 4)
                or record_length > MAX_RECORD_SIZE
            ):
                state.record_buffer.clear()
                state.handshake_buffer.clear()
                break

            total_length = 5 + record_length

            if len(state.record_buffer) < total_length:
                break

            record = bytes(state.record_buffer[:total_length])
            del state.record_buffer[:total_length]

            # ClientHello is a TLS handshake message.
            if content_type != 22:
                continue

            state.handshake_buffer.extend(record[5:])

            if len(state.handshake_buffer) > MAX_STREAM_BUFFER:
                state.handshake_buffer.clear()
                continue

            # Handshake messages have a 1-byte type and 3-byte length.
            while len(state.handshake_buffer) >= 4:

                handshake_type = state.handshake_buffer[0]

                handshake_length = int.from_bytes(
                    state.handshake_buffer[1:4], "big"
                )

                if handshake_length > MAX_STREAM_BUFFER:
                    state.handshake_buffer.clear()
                    break

                message_length = 4 + handshake_length

                if len(state.handshake_buffer) < message_length:
                    break

                message = bytes(
                    state.handshake_buffer[:message_length]
                )

                del state.handshake_buffer[:message_length]

                # Type 1 = ClientHello.
                if handshake_type != 1:
                    continue

                # Reconstruct a complete TLS record around the
                # reassembled handshake message for Scapy.
                synthetic_record = (
                    b"\x16\x03\x03"
                    + len(message).to_bytes(2, "big")
                    + message
                )

                try:
                    parsed = TLS(synthetic_record)

                    if parsed.haslayer(TLSClientHello):
                        hello = parsed.getlayer(TLSClientHello)
                        findings.append(hello)

                except Exception:
                    continue

        return findings

    def inspect(self, packet, callback):

        from scapy.layers.inet import IP, TCP

        if not packet.haslayer(IP) or not packet.haslayer(TCP):
            return

        tcp = packet[TCP]

        # TCP payload may be represented as Raw, Padding, or
        # another Scapy layer. Read the TCP payload directly.
        payload = bytes(tcp.payload)

        if not payload:
            return

        src = packet[IP].src
        dst = packet[IP].dst
        sport = int(tcp.sport)
        dport = int(tcp.dport)

        # Directional flow key: client-to-server is tracked separately
        # from server-to-client.
        flow_key = (src, sport, dst, dport)

        now = time.time()
        self._cleanup(now)

        sequence = int(tcp.seq) & 0xFFFFFFFF

        state = self.flows.get(flow_key)

        if state is None:
            state = FlowState(sequence, now)
            self.flows[flow_key] = state

        state.last_seen = now

        distance = self._sequence_distance(
            sequence, state.next_seq
        )

        if distance > 0:
            # Out-of-order segment. Hold it until the missing
            # sequence range arrives.
            if len(state.pending) < 128:
                state.pending.setdefault(sequence, payload)
            return

        if distance < 0:
            # Retransmission or overlapping segment.
            overlap = -distance

            if overlap >= len(payload):
                return

            payload = payload[overlap:]

        findings = self._consume_tcp_bytes(state, payload)

        state.next_seq = (
            state.next_seq + len(payload)
        ) & 0xFFFFFFFF

        # Release any now-contiguous out-of-order segments.
        while state.next_seq in state.pending:
            queued = state.pending.pop(state.next_seq)

            findings.extend(
                self._consume_tcp_bytes(state, queued)
            )

            state.next_seq = (
                state.next_seq + len(queued)
            ) & 0xFFFFFFFF

        for hello in findings:
            try:
                metadata = analyze_client_hello(
                    hello,
                    destination_ip=dst
                )

                callback(
                    metadata,
                    src,
                    dst,
                    sport,
                    dport
                )

            except Exception as exc:
                print(f"[!] TLS inspection error: {exc}")
