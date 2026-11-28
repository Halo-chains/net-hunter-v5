import logging
import threading

from scapy.all import IP
from netfilterqueue import NetfilterQueue


class NFQueueEnforcer:
    def __init__(
        self,
        queue_num=5,
        enforce=False,
        confidence_threshold=0.90,
        blocked_destinations=None,
        decision_callback=None,
        packet_callback=None,
    ):
        self.queue_num = queue_num
        self.enforce = bool(enforce)
        self.confidence_threshold = float(confidence_threshold)
        self.blocked_destinations = set(blocked_destinations or [])
        self.decision_callback = decision_callback
        self.packet_callback = packet_callback

        self.nfqueue = None
        self.bound = False
        self.ready = threading.Event()
        self.lifecycle_lock = threading.Lock()
        self.stopping = threading.Event()
        self.logger = logging.getLogger("NetHunter.NFQUEUE")

    def should_drop(self, packet):
        if (
            not self.enforce
            or not self.blocked_destinations
            or not self.decision_callback
        ):
            return False, None

        try:
            decision = self.decision_callback(packet)

            if not isinstance(decision, dict):
                return False, None

            confidence = float(decision.get("confidence_score", 0))
            destination = decision.get("destination_ip")

            authorized = destination in self.blocked_destinations
            return (
                authorized and confidence >= self.confidence_threshold,
                decision,
            )

        except Exception:
            self.logger.exception("NFQUEUE decision failed; accepting packet")
            return False, None

    def callback(self, nf_packet):
        packet = None
        decision = None
        dropped = False
        verdict_confirmed = False

        try:
            packet = IP(nf_packet.get_payload())
            should_drop, decision = self.should_drop(packet)

            if should_drop:
                try:
                    nf_packet.drop()
                    dropped = True
                    verdict_confirmed = True
                    self.logger.warning(
                        "NFQUEUE DROP: %s -> %s",
                        packet.src,
                        packet.dst,
                    )
                except Exception:
                    self.logger.exception(
                        "NF_DROP failed; attempting NF_ACCEPT"
                    )
                    nf_packet.accept()
                    verdict_confirmed = True
            else:
                nf_packet.accept()
                verdict_confirmed = True

        except Exception:
            self.logger.exception(
                "NFQUEUE callback failed; attempting NF_ACCEPT"
            )
            try:
                nf_packet.accept()
                dropped = False
                verdict_confirmed = True
            except Exception:
                self.logger.exception("Could not issue NFQUEUE ACCEPT")

        finally:
            if (
                packet is not None
                and self.packet_callback
                and verdict_confirmed
            ):
                try:
                    self.packet_callback(packet, decision, dropped)
                except Exception:
                    self.logger.exception(
                        "NFQUEUE packet observer failed"
                    )
    def start(self):
        with self.lifecycle_lock:
            if self.bound:
                raise RuntimeError("NFQUEUE is already bound")

            self.stopping.clear()
            self.nfqueue = NetfilterQueue()

            try:
                self.nfqueue.bind(self.queue_num, self.callback)
                self.bound = True
                self.ready.set()

            except Exception:
                self.ready.clear()
                self.nfqueue = None
                raise

        try:
            self.logger.info(
                "NFQUEUE %s started; enforcement=%s",
                self.queue_num,
                self.enforce,
            )

            while not self.stopping.is_set():
                with self.lifecycle_lock:
                    if self.stopping.is_set() or not self.bound:
                        break

                    self.nfqueue.run(block=False)

                self.stopping.wait(0.01)

        finally:
            self.stop()

    def stop(self):
        self.stopping.set()

        with self.lifecycle_lock:
            if self.bound:
                try:
                    self.nfqueue.unbind()
                    self.logger.info("NFQUEUE unbound")
                finally:
                    self.bound = False
                    self.ready.clear()
                    self.nfqueue = None
            else:
                self.ready.clear()
