from scapy.layers.tls.all import TLSClientHello
from scapy.layers.tls.extensions import (
    TLS_Ext_ServerName,
    TLS_Ext_SupportedVersion_CH
)
from scapy.layers.tls.extensions import ServerName

from tls_fingerprint import (
    extract_sni,
    extract_tls_version,
    extract_cipher_suites,
    extract_extensions,
    generate_ja4_style,
    analyze_client_hello,
    is_grease
)


def make_client_hello(include_sni=True):
    extensions = []

    if include_sni:
        extensions.append(
            TLS_Ext_ServerName(
                servernames=[
                    ServerName(servername=b"example.com")
                ]
            )
        )

    extensions.append(
        TLS_Ext_SupportedVersion_CH(
            versions=[0x0304, 0x0303]
        )
    )

    return TLSClientHello(
        version=0x0303,
        ciphers=[0x1301, 0x1302, 0xC02F],
        ext=extensions
    )


def test_extract_sni():
    hello = make_client_hello()
    assert extract_sni(hello) == "example.com"


def test_missing_sni():
    hello = make_client_hello(include_sni=False)
    assert extract_sni(hello) is None


def test_supported_tls_version():
    hello = make_client_hello()
    assert extract_tls_version(hello) == 0x0304


def test_cipher_suites():
    hello = make_client_hello()
    assert extract_cipher_suites(hello) == [
        0x1301, 0x1302, 0xC02F
    ]


def test_grease_detection():
    assert is_grease(0x0A0A)
    assert is_grease(0x1A1A)
    assert not is_grease(0x1301)


def test_fingerprint_is_deterministic():
    hello = make_client_hello()

    first = generate_ja4_style(hello)
    second = generate_ja4_style(hello)

    assert first["fingerprint"] == second["fingerprint"]


def test_missing_sni_anomaly():
    hello = make_client_hello(include_sni=False)

    result = analyze_client_hello(
        hello,
        destination_ip="203.0.113.10"
    )

    assert "MISSING_SNI" in result["anomalies"]
    assert "DIRECT_IP_NO_SNI" in result["anomalies"]
    assert result["suspicious"] is True


def test_known_fingerprint_allowlist():
    hello = make_client_hello()

    baseline = generate_ja4_style(hello)["fingerprint"]

    result = analyze_client_hello(
        hello,
        known_fingerprints={baseline}
    )

    assert "UNKNOWN_TLS_FINGERPRINT" not in result["anomalies"]


def test_unknown_fingerprint():
    hello = make_client_hello()

    result = analyze_client_hello(
        hello,
        known_fingerprints={"known-fingerprint"}
    )

    assert "UNKNOWN_TLS_FINGERPRINT" in result["anomalies"]


def test_alpn_extracts_protocol_values():
    from scapy.layers.tls.all import TLSClientHello
    from scapy.layers.tls.extensions import TLS_Ext_ALPN, ProtocolName
    from tls_fingerprint import extract_alpn

    hello = TLSClientHello(
        ext=[
            TLS_Ext_ALPN(
                protocols=[
                    ProtocolName(protocol=b"h2"),
                    ProtocolName(protocol=b"http/1.1")
                ]
            )
        ]
    )

    assert extract_alpn(hello) == ["h2", "http/1.1"]
