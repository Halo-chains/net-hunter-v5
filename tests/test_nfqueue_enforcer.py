from unittest.mock import Mock
from scapy.all import IP

from nfqueue_enforcer import NFQueueEnforcer


def make_packet():
    return IP(src="192.168.186.128", dst="198.51.100.20")


def test_monitor_only_accepts_packet():
    enforcer = NFQueueEnforcer()
    packet = Mock()
    packet.get_payload.return_value = bytes(make_packet())

    enforcer.callback(packet)

    packet.accept.assert_called_once()
    packet.drop.assert_not_called()


def test_authorized_high_confidence_target_is_dropped():
    enforcer = NFQueueEnforcer(
        enforce=True,
        confidence_threshold=0.90,
        blocked_destinations={"198.51.100.20"},
        decision_callback=lambda packet: {
            "confidence_score": 0.95,
            "destination_ip": packet.dst
        }
    )

    packet = Mock()
    packet.get_payload.return_value = bytes(make_packet())

    enforcer.callback(packet)

    packet.drop.assert_called_once()
    packet.accept.assert_not_called()


def test_unauthorized_destination_is_accepted():
    enforcer = NFQueueEnforcer(
        enforce=True,
        blocked_destinations={"203.0.113.50"},
        decision_callback=lambda packet: {
            "confidence_score": 1.0,
            "destination_ip": packet.dst
        }
    )

    packet = Mock()
    packet.get_payload.return_value = bytes(make_packet())

    enforcer.callback(packet)

    packet.accept.assert_called_once()
    packet.drop.assert_not_called()


def test_low_confidence_target_is_accepted():
    enforcer = NFQueueEnforcer(
        enforce=True,
        confidence_threshold=0.90,
        blocked_destinations={"198.51.100.20"},
        decision_callback=lambda packet: {
            "confidence_score": 0.70,
            "destination_ip": packet.dst
        }
    )

    packet = Mock()
    packet.get_payload.return_value = bytes(make_packet())

    enforcer.callback(packet)

    packet.accept.assert_called_once()
    packet.drop.assert_not_called()


def test_callback_failure_accepts_packet():
    enforcer = NFQueueEnforcer(
        enforce=True,
        blocked_destinations={"198.51.100.20"},
        decision_callback=lambda packet: 1 / 0
    )

    packet = Mock()
    packet.get_payload.return_value = bytes(make_packet())

    enforcer.callback(packet)

    packet.accept.assert_called_once()
    packet.drop.assert_not_called()
