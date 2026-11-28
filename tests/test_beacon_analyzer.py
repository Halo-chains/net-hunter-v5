from scapy.all import IP, TCP, UDP, Raw

from beacon_analyzer import BeaconAnalyzer


LOCAL = "192.0.2.10"
REMOTE = "198.51.100.20"


def make_packet(
    outbound=True,
    transport="tcp",
    sport=40000,
    dport=443,
    payload=b"A" * 100
):
    if outbound:
        src, dst = LOCAL, REMOTE
    else:
        src, dst = REMOTE, LOCAL

    if transport == "tcp":
        layer = TCP(sport=sport, dport=dport)
    else:
        layer = UDP(sport=sport, dport=dport)

    return IP(src=src, dst=dst) / layer / Raw(load=payload)


def test_minimum_samples_required():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    for i in range(5):
        result = analyzer.observe(
            make_packet(),
            now=1000 + i
        )

    assert result is None


def test_regular_beacon_with_asymmetry_and_entropy():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = None

    # Six regular outbound observations with smaller inbound responses.
    # Use reversed ports so both directions belong to the same flow.
    for i in range(6):
        timestamp = 1000 + (i * 10)

        analyzer.observe(
            make_packet(
                outbound=False,
                sport=443,
                dport=40000,
                payload=b"R" * 30
            ),
            now=timestamp - 0.1
        )

        result = analyzer.observe(
            make_packet(payload=bytes(range(100))),
            now=timestamp
        )

    assert result is not None
    assert result["alert_type"] == "C2_MULTI_FEATURE"
    assert "REGULAR_BEACON_TIMING" in result["features"]
    assert "OUTBOUND_BYTE_ASYMMETRY" in result["features"]
    assert "HIGH_PAYLOAD_ENTROPY" in result["features"]
    assert result["confidence_score"] >= 0.65


def test_benign_dns_excluded():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = analyzer.observe(
        make_packet(
            transport="udp",
            dport=53,
            payload=b"A" * 100
        ),
        now=1000
    )

    assert result is None
    assert len(analyzer.flows) == 0


def test_benign_ntp_excluded():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = analyzer.observe(
        make_packet(
            transport="udp",
            dport=123,
            payload=b"A" * 100
        ),
        now=1000
    )

    assert result is None


def test_jittered_timing_does_not_score_as_regular():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    times = [
        1000, 1010, 1025, 1035, 1055, 1065
    ]

    result = None

    for timestamp in times:
        result = analyzer.observe(
            make_packet(payload=bytes(range(100))),
            now=timestamp
        )

    assert result is None


def test_inbound_traffic_does_not_count_as_outbound_beacon():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    for i in range(6):
        result = analyzer.observe(
            make_packet(
                outbound=False,
                payload=bytes(range(100))
            ),
            now=1000 + (i * 10)
        )

    assert result is None


def test_burst_traffic_does_not_score_as_regular_beacon():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    # Two short bursts separated by a long pause.
    times = [
        1000, 1000.1, 1000.2,
        1010, 1010.1, 1010.2
    ]

    result = None

    for timestamp in times:
        result = analyzer.observe(
            make_packet(payload=bytes(range(100))),
            now=timestamp
        )

    assert result is None


def test_balanced_request_response_does_not_trigger_asymmetry():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = None

    for i in range(6):
        timestamp = 1000 + (i * 10)

        result = analyzer.observe(
            make_packet(payload=bytes(range(100))),
            now=timestamp
        )

        result = analyzer.observe(
            make_packet(
                outbound=False,
                payload=bytes(range(100))
            ),
            now=timestamp + 0.1
        )

    assert result is None


def test_low_entropy_periodic_traffic_does_not_trigger_alone():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = None

    for i in range(6):
        result = analyzer.observe(
            make_packet(payload=b"A" * 100),
            now=1000 + (i * 10)
        )

    assert result is None


def test_low_entropy_padding_dilutes_mixed_payload_entropy():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = None

    for i in range(6):
        timestamp = 1000 + (i * 10)

        # One high-entropy payload followed by five low-entropy payloads.
        payload = bytes(range(100)) if i == 0 else b"A" * 100

        analyzer.observe(
            make_packet(
                outbound=False,
                sport=443,
                dport=40000,
                payload=b"B" * 100
            ),
            now=timestamp - 0.1
        )

        result = analyzer.observe(
            make_packet(payload=payload),
            now=timestamp
        )

    assert result is None


def test_separate_remote_flows_do_not_share_beacon_samples():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    for i in range(6):
        packet = make_packet(payload=bytes(range(100)))

        # Alternate between two different remote endpoints.
        packet[IP].dst = (
            "198.51.100.21" if i % 2 == 0
            else "198.51.100.22"
        )

        result = analyzer.observe(
            packet,
            now=1000 + (i * 10)
        )

        assert result is None

    assert len(analyzer.flows) == 2


def test_regular_high_entropy_udp_beacon_is_detected():
    analyzer = BeaconAnalyzer(local_ips={LOCAL})

    result = None

    for i in range(6):
        timestamp = 1000 + (i * 10)

        analyzer.observe(
            make_packet(
                outbound=False,
                transport="udp",
                sport=443,
                dport=40000,
                payload=b"R" * 30
            ),
            now=timestamp - 0.1
        )

        result = analyzer.observe(
            make_packet(
                transport="udp",
                payload=bytes(range(100))
            ),
            now=timestamp
        )

    assert result is not None
    assert result["alert_type"] == "C2_MULTI_FEATURE"
    assert result["transport"] == "udp"
    assert "REGULAR_BEACON_TIMING" in result["features"]
    assert "OUTBOUND_BYTE_ASYMMETRY" in result["features"]
