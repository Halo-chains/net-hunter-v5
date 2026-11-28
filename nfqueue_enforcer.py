#!/usr/bin/env python3
"""
Net Hunter v5.0 NFQUEUE enforcement module.

Default behaviour: monitor-only.
Blocking requires explicit enforcement and an authorized target.
"""

import logging
from scapy.all import IP
from netfilterqueue import NetfilterQueue


class NFQueueEnforcer:

    def __init__(
        self,
        queue_num=5,
        enforce=False,
        confidence_threshold=0.90,
        blocked_destinations=None,
        decision_callback=None
    ):
        self.queue_num = queue_num
        self.enforce = bool(enforce)
        self.confidence_threshold = confidence_threshold
        self.blocked_destinations = set(blocked_destinations or [])
        self.decision_callback = decision_callback

        # Queue creation is deferred until start().
        # This allows safe initialization and testing without root.
        self.nfqueue = None
        self.bound = False

        self.logger = logging.getLogger("NetHunter.NFQUEUE")

    def should_drop(self, packet):

        # Enforcement must be explicitly enabled.
        if not self.enforce:
            return False

        # No authorized targets means no blocking.
        if not self.blocked_destinations:
            return False

        if self.decision_callback is None:
            return False

        try:
            decision = self.decision_callback(packet)

            if not isinstance(decision, dict):
                return False

            confidence = float(
                decision.get("confidence_score", 0.0)
            )

            destination = decision.get("destination_ip")

            return (
                confidence >= self.confidence_threshold
                and destination in self.blocked_destinations
            )

        except Exception:
            self.logger.exception("Verdict evaluation failed")
            return False

    def callback(self, nf_packet):

        try:
            raw_payload = nf_packet.get_payload()
            packet = IP(raw_payload)

            if self.should_drop(packet):
                nf_packet.drop()
                self.logger.warning(
                    "NFQUEUE DROP: %s -> %s",
                    packet.src,
                    packet.dst
                )
                return

            nf_packet.accept()

        except Exception:
            self.logger.exception(
                "Packet processing failed; accepting packet"
            )

            try:
                nf_packet.accept()
            except Exception:
                self.logger.exception(
                    "Could not issue NF_ACCEPT"
                )

    def start(self):

        if self.bound:
            raise RuntimeError("NFQUEUE is already bound")

        if self.nfqueue is None:
            self.nfqueue = NetfilterQueue()

        self.nfqueue.bind(
            self.queue_num,
            self.callback
        )

        self.bound = True

        self.logger.info(
            "NFQUEUE %s started; enforcement=%s",
            self.queue_num,
            self.enforce
        )

        try:
            self.nfqueue.run()

        finally:
            self.stop()

    def stop(self):

        if self.bound:
            self.nfqueue.unbind()
            self.bound = False

            self.logger.info("NFQUEUE unbound")
