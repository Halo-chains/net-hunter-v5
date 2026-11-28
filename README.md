# Net Hunter v5.0

Net Hunter v5.0 is a Python network security sensor extending the v4 baseline with TLS ClientHello inspection, custom JA4-style fingerprinting, multi-feature command-and-control (C2) detection, and an NFQUEUE enforcement module.

## Features

- TLS ClientHello parsing: SNI, TLS version, cipher suites, extensions and ALPN.
- Deterministic custom TLS fingerprint (JA4-style; not the official JA4 specification).
- TLS fingerprint and SNI anomaly alerts.
- C2 analysis using timing regularity, traffic asymmetry and payload entropy.
- NFQUEUE monitor-only and verdict logic.
- JSON alert forwarding to Splunk HTTP Event Collector (HEC).
- systemd lifecycle management with restart and watchdog configuration.

## Project structure

- `net_hunter_v5.py` — main sensor
- `tls_fingerprint.py` — TLS metadata and fingerprinting
- `tls_stream.py` — TCP stream inspection and ClientHello reconstruction
- `beacon_analyzer.py` — multi-feature C2 analysis
- `nfqueue_enforcer.py` — NFQUEUE verdict module
- `tests/` — automated test suite
- `systemd/` — service unit template

## Requirements

- Linux and Python 3
- Scapy
- pytest for tests
- NetfilterQueue support for NFQUEUE operations
- Appropriate privileges for packet capture and queue operations

Install dependencies using packages appropriate for your Linux distribution.

## Run tests

From the project directory:

    python3 -m pytest -q

Recorded validation: **28 tests passed**.

## Splunk configuration

Configure the Splunk HEC URL and token in `/etc/net_hunter/env` on the sensor host. Keep this file outside the repository and protect it with restrictive permissions. Never commit real tokens or credentials.

## systemd deployment

The supplied unit assumes installation at `/opt/net-hunter-v5` and an environment file at `/etc/net_hunter/env`. Review paths and settings for your host before deployment.

The service runs as root to support packet capture and NFQUEUE operations. Review this privilege requirement before production use.

## Enforcement safety

Enforcement is disabled by default (`NET_HUNTER_ENFORCEMENT=0`). Unit tests cover verdict decisions, but live kernel NFQUEUE binding and real firewall-driven packet drops were not verified in the recorded lab validation. Do not enable enforcement without separate controlled testing and authorization.

## Splunk validation

HEC ingestion and field mappings for the Network_Traffic and Network_Resolution CIM data models were validated in the lab.

Intrusion_Detection/Malware CIM mappings, malformed-event drop accounting, and Job Inspector warm/cold run-duration measurements remain unverified.

## Limitations

- The fingerprint is custom and JA4-style, not official JA4.
- TCP stream reassembly has limitations with complex out-of-order and overlapping segments.
- C2 detection is heuristic; synthetic tests do not establish real-world false-positive or false-negative rates.
- A watchdog heartbeat does not guarantee every packet-processing component is healthy.
- Live NFQUEUE enforcement has not been demonstrated.

## Security

Do not publish credentials, local environment files, private keys, raw packet captures, sensitive logs or machine-specific configuration. Publish only sanitized evidence.
