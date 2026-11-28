from scapy.all import IP, TCP, Raw
from scapy.layers.tls.all import TLS, TLSClientHello
from scapy.layers.tls.extensions import TLS_Ext_ServerName
from scapy.layers.tls.extensions import ServerName

from tls_stream import TLSStreamInspector


def test_split_tcp_clienthello_reconstruction():

    hello = TLSClientHello(
        version=0x0303,
        ciphers=[0x1301, 0x1302, 0x1303],
        ext=[
            TLS_Ext_ServerName(
                servernames=[
                    ServerName(servername=b"example.com")
                ]
            )
        ]
    )

    wire = bytes(TLS(msg=hello))
    split = len(wire) // 2

    first = wire[:split]
    second = wire[split:]

    inspector = TLSStreamInspector()
    results = []

    def callback(metadata, src, dst, sport, dport):
        results.append(metadata)

    packet1 = (
        IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=40000, dport=443, seq=1000)
        / Raw(load=first)
    )

    packet2 = (
        IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(
            sport=40000,
            dport=443,
            seq=1000 + len(first)
        )
        / Raw(load=second)
    )

    inspector.inspect(packet1, callback)
    inspector.inspect(packet2, callback)

    assert len(results) == 1
    assert results[0]["sni"] == "example.com"
    assert results[0]["fingerprint"].startswith("NH5-TLS-")
