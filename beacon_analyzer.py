#!/usr/bin/env python3
"""
Net Hunter v5 C2 multi-feature beacon analyzer.

Monitor-only detection:
- Robust inter-arrival timing analysis using median/MAD
- Outbound/inbound byte asymmetry
- Payload entropy
- Minimum observation requirements
- Common benign protocol exclusions

This is a heuristic detector, not proof of malicious activity.
"""

import math
import statistics
import time
from collections import defaultdict
from dataclasses import dataclass, field

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw


MIN_SAMPLES = 6
MAX_SAMPLES = 64
FLOW_TIMEOUT = 300
ALERT_COOLDOWN = 300

TIMING_WEIGHT = 0.45
ASYMMETRY_WEIGHT = 0.30
ENTROPY_WEIGHT = 0.25

SCORE_THRESHOLD = 0.75

BENIGN_UDP_PORTS = {
    53, 67, 68, 123, 5353, 5355
}

BENIGN_TCP_PORTS = {
    22, 53
}


def calculate_entropy(data):
    if not data:
        return 0.0

    counts = defaultdict(int)

    for byte in data:
        counts[byte] += 1

    length = len(data)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


@dataclass
class FlowState:
    outbound_bytes: int = 0
    inbound_bytes: int = 0
    outbound_times: list = field(default_factory=list)
    entropies: list = field(default_factory=list)
    last_seen: float = 0.0
    last_alert: float = 0.0


class BeaconAnalyzer:

    def __init__(
        self,
        local_ips=None,
        score_threshold=SCORE_THRESHOLD
    ):
        self.local_ips = set(local_ips or [])
        self.score_threshold = score_threshold
        self.flows = {}

    def _cleanup(self, now):
        expired = [
            key for key, state in self.flows.items()
            if now - state.last_seen > FLOW_TIMEOUT
        ]

        for key in expired:
            del self.flows[key]

    @staticmethod
    def _is_excluded(packet, sport, dport, transport):

        if transport == "udp":
            if sport in BENIGN_UDP_PORTS or dport in BENIGN_UDP_PORTS:
                return True

        if transport == "tcp":
            if sport in BENIGN_TCP_PORTS or dport in BENIGN_TCP_PORTS:
                return True

        destination = packet[IP].dst

        if (
            destination.startswith("224.")
            or destination.startswith("239.")
            or destination.endswith(".255")
            or destination == "255.255.255.255"
        ):
            return True

        return False

    @staticmethod
    def _timing_score(timestamps):

        if len(timestamps) < MIN_SAMPLES:
            return 0.0

        intervals = [
            timestamps[i] - timestamps[i - 1]
            for i in range(1, len(timestamps))
        ]

        if len(intervals) < MIN_SAMPLES - 1:
            return 0.0

        if any(value <= 0 for value in intervals):
            return 0.0

        median_interval = statistics.median(intervals)

        if median_interval <= 0:
            return 0.0

        # Robust dispersion measure 1: median absolute deviation.
        deviations = [
            abs(value - median_interval)
            for value in intervals
        ]

        mad = statistics.median(deviations)
        mad_ratio = mad / median_interval

        # Robust dispersion measure 2: interquartile range.
        # This catches variation that MAD can miss when
        # several intervals have exactly the same value.
        quartiles = statistics.quantiles(
            intervals,
            n=4,
            method="inclusive"
        )

        q1, q3 = quartiles[0], quartiles[2]
        iqr_ratio = (q3 - q1) / median_interval

        dispersion = max(mad_ratio, iqr_ratio)

        # Reject burst-and-pause patterns. A single long gap
        # must not be hidden by several identical short intervals.
        max_gap_ratio = max(intervals) / median_interval

        if dispersion <= 0.20 and max_gap_ratio <= 4.0:
            return TIMING_WEIGHT

        return 0.0

    @staticmethod
    def _asymmetry_score(state):

        outbound = state.outbound_bytes
        inbound = state.inbound_bytes

        if outbound < 512 or inbound < 128:
            return 0.0

        ratio = outbound / inbound

        if ratio >= 3.0:
            return ASYMMETRY_WEIGHT

        return 0.0

    @staticmethod
    def _entropy_score(state):

        if not state.entropies:
            return 0.0

        average_entropy = statistics.mean(state.entropies)

        if average_entropy >= 4.2:
            return ENTROPY_WEIGHT

        return 0.0

    def observe(self, packet, now=None):

        if now is None:
            now = time.time()

        if not packet.haslayer(IP):
            return None

        if packet.haslayer(TCP):
            transport = "tcp"
            layer = packet[TCP]

        elif packet.haslayer(UDP):
            transport = "udp"
            layer = packet[UDP]

        else:
            return None

        src = packet[IP].src
        dst = packet[IP].dst
        sport = int(layer.sport)
        dport = int(layer.dport)

        # Only inspect traffic involving a configured local address.
        if not self.local_ips:
            return None

        outbound = src in self.local_ips
        inbound = dst in self.local_ips

        if outbound == inbound:
            return None

        if self._is_excluded(
            packet, sport, dport, transport
        ):
            return None

        payload = bytes(layer.payload)

        if not payload:
            return None

        if outbound:
            flow_key = (
                src, sport, dst, dport, transport
            )
        else:
            flow_key = (
                dst, dport, src, sport, transport
            )

        self._cleanup(now)

        state = self.flows.setdefault(
            flow_key,
            FlowState()
        )

        state.last_seen = now

        if outbound:
            state.outbound_bytes += len(payload)

            state.outbound_times.append(now)

            if len(state.outbound_times) > MAX_SAMPLES:
                state.outbound_times.pop(0)

        else:
            state.inbound_bytes += len(payload)

        # Only measure sufficiently large payloads.
        if len(payload) >= 32:
            state.entropies.append(
                calculate_entropy(payload)
            )

            if len(state.entropies) > MAX_SAMPLES:
                state.entropies.pop(0)

        timing_score = self._timing_score(
            state.outbound_times
        )

        asymmetry_score = self._asymmetry_score(state)
        entropy_score = self._entropy_score(state)

        score = (
            timing_score
            + asymmetry_score
            + entropy_score
        )

        features = []

        if timing_score:
            features.append("REGULAR_BEACON_TIMING")

        if asymmetry_score:
            features.append("OUTBOUND_BYTE_ASYMMETRY")

        if entropy_score:
            features.append("HIGH_PAYLOAD_ENTROPY")

        if len(features) < 2:
            return None

        if score < self.score_threshold:
            return None

        if now - state.last_alert < ALERT_COOLDOWN:
            return None

        state.last_alert = now

        intervals = [
            state.outbound_times[i]
            - state.outbound_times[i - 1]
            for i in range(1, len(state.outbound_times))
        ]

        return {
            "alert_type": "C2_MULTI_FEATURE",
            "confidence_score": round(score, 3),
            "features": features,
            "source_ip": flow_key[0],
            "destination_ip": flow_key[2],
            "destination_port": flow_key[3],
            "transport": transport,
            "outbound_bytes": state.outbound_bytes,
            "inbound_bytes": state.inbound_bytes,
            "mean_interval": (
                round(statistics.mean(intervals), 3)
                if intervals else None
            ),
            "timing_score": round(timing_score, 3),
            "asymmetry_score": round(asymmetry_score, 3),
            "entropy_score": round(entropy_score, 3)
        }
