#!/usr/bin/env python3

"""
Net Hunter v5 TLS ClientHello Fingerprinting.

Produces a deterministic JA4-inspired Net Hunter fingerprint.
This is not a claim of full official JA4 compatibility.
"""

import hashlib
import ipaddress

from scapy.layers.tls.extensions import TLS_Ext_ServerName
from scapy.layers.tls.extensions import TLS_Ext_SupportedVersion_CH
from scapy.layers.tls.extensions import TLS_Ext_ALPN


GREASE_MASK = 0x0F0F
GREASE_VALUE = 0x0A0A


def is_grease(value):
    """Identify GREASE values used in TLS."""
    try:
        value = int(value)
        return (value & GREASE_MASK) == GREASE_VALUE
    except (TypeError, ValueError):
        return False


def clean_tls_values(values):
    """Convert TLS identifiers to integers and remove GREASE."""
    cleaned = []

    for value in values or []:
        try:
            number = int(value)
            if not is_grease(number):
                cleaned.append(number)
        except (TypeError, ValueError):
            continue

    return cleaned


def extract_sni(client_hello):
    """Extract the first hostname from a ClientHello SNI extension."""
    for extension in getattr(client_hello, "ext", []) or []:
        if isinstance(extension, TLS_Ext_ServerName):
            for server_name in getattr(extension, "servernames", []) or []:
                name = getattr(server_name, "servername", None)

                if isinstance(name, bytes):
                    name = name.decode("ascii", errors="ignore")

                if name:
                    return str(name).rstrip(".").lower()

    return None


def extract_tls_version(client_hello):
    """
    Return the highest advertised supported TLS version.

    Falls back to the legacy ClientHello version if the
    Supported Versions extension is absent.
    """
    versions = []

    for extension in getattr(client_hello, "ext", []) or []:
        if isinstance(extension, TLS_Ext_SupportedVersion_CH):
            versions.extend(
                clean_tls_values(
                    getattr(extension, "versions", [])
                )
            )

    if versions:
        return max(versions)

    try:
        return int(client_hello.version)
    except (AttributeError, TypeError, ValueError):
        return None


def extract_cipher_suites(client_hello):
    """Return ClientHello cipher suites without GREASE values."""
    return clean_tls_values(
        getattr(client_hello, "ciphers", [])
    )


def extract_extensions(client_hello):
    """Return extension IDs without GREASE values."""
    extension_ids = []

    for extension in getattr(client_hello, "ext", []) or []:
        try:
            extension_id = int(extension.type)

            if not is_grease(extension_id):
                extension_ids.append(extension_id)

        except (AttributeError, TypeError, ValueError):
            continue

    return extension_ids


def extract_alpn(client_hello):
    protocols = []

    for extension in getattr(client_hello, "ext", []) or []:
        if isinstance(extension, TLS_Ext_ALPN):
            for item in getattr(extension, "protocols", []) or []:

                # Scapy represents ALPN entries as ProtocolName
                # packet objects containing a "protocol" field.
                protocol = getattr(item, "protocol", item)

                if isinstance(protocol, bytes):
                    protocol = protocol.decode(
                        "ascii", errors="ignore"
                    )

                if isinstance(protocol, str) and protocol:
                    protocols.append(protocol)

    return protocols


def is_ip_address(value):
    """Return True if a value is an IPv4 or IPv6 address."""
    if not value:
        return False

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def generate_ja4_style(
    client_hello,
    destination_ip=None
):
    """
    Generate a deterministic JA4-inspired Net Hunter fingerprint.

    The hash is based on normalized TLS metadata. It is not
    an official JA4 fingerprint.
    """
    sni = extract_sni(client_hello)
    version = extract_tls_version(client_hello)
    ciphers = extract_cipher_suites(client_hello)
    extensions = extract_extensions(client_hello)
    alpn = extract_alpn(client_hello)

    cipher_text = ",".join(
        f"{value:04x}" for value in ciphers
    )

    extension_text = ",".join(
        f"{value:04x}" for value in extensions
    )

    alpn_text = ",".join(alpn)

    canonical = "|".join([
        str(version),
        sni or "",
        cipher_text,
        extension_text,
        alpn_text
    ])

    digest = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()[:16]

    version_label = (
        f"{version:04x}" if version is not None else "unknown"
    )

    sni_label = "s" if sni else "i"

    fingerprint = (
        f"NH5-TLS-{version_label}-"
        f"{sni_label}-{len(ciphers):02d}-"
        f"{len(extensions):02d}-{digest}"
    )

    anomalies = []

    if not sni:
        anomalies.append("MISSING_SNI")

    if sni and is_ip_address(sni):
        anomalies.append("IP_ADDRESS_IN_SNI")

    if destination_ip and is_ip_address(destination_ip):
        if not sni:
            anomalies.append("DIRECT_IP_NO_SNI")

    metadata = {
        "fingerprint": fingerprint,
        "fingerprint_type": "NH5_JA4_STYLE",
        "sni": sni,
        "tls_version": version,
        "cipher_suites": ciphers,
        "extension_ids": extensions,
        "alpn_protocols": alpn,
        "cipher_count": len(ciphers),
        "extension_count": len(extensions),
        "anomalies": anomalies
    }

    return metadata


def analyze_client_hello(
    client_hello,
    destination_ip=None,
    known_fingerprints=None
):
    """
    Analyze a ClientHello and optionally compare it with
    a supplied known-fingerprint allowlist.
    """
    result = generate_ja4_style(
        client_hello,
        destination_ip=destination_ip
    )

    if known_fingerprints is not None:
        if result["fingerprint"] not in known_fingerprints:
            result["anomalies"].append(
                "UNKNOWN_TLS_FINGERPRINT"
            )

    result["suspicious"] = bool(result["anomalies"])

    return result
