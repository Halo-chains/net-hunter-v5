
#!/usr/bin/env python3

import os
import json
import time
import math
import base64
import binascii
import socket
import threading
import queue
import statistics
import signal
import ipaddress
import subprocess
from datetime import datetime
from urllib.parse import urlsplit

from scapy.all import sniff, wrpcap, IP, TCP, UDP, DNSQR, Raw, get_if_addr
from tls_stream import TLSStreamInspector
from beacon_analyzer import BeaconAnalyzer
from nfqueue_enforcer import NFQueueEnforcer

try:
    from systemd.daemon import notify
except ImportError:
    notify = None

try:
    import requests
except ImportError:
    requests = None


# ============================================================
# Net Hunter v5.0
# TLS Fingerprinting + Multi-Feature C2 Detection
# ============================================================

INTERFACE = "eth0"

# Identify the sensor's local address for directional flow analysis.
LOCAL_IP = os.environ.get("LOCAL_IP") or get_if_addr(INTERFACE)

beacon_analyzer = BeaconAnalyzer(
    local_ips={LOCAL_IP} if LOCAL_IP and LOCAL_IP != "0.0.0.0" else set()
)

CAPTURE_DIR = "/var/log/net_hunter/captures"
ALERT_FILE = "/var/log/net_hunter/alerts.json"

ROTATION_SECONDS = 300
RETENTION_SECONDS = 86400

DNS_TUNNELING_THRESHOLD = 4.2
HTTP_URI_ENTROPY_THRESHOLD = 4.2
MIN_HTTP_URI_LENGTH = 12

C2_VARIATION_THRESHOLD = 10.0
C2_ALERT_COOLDOWN = 300


# ============================================================
# Systemd Watchdog Integration
# ============================================================

def systemd_notify(message):

    if notify is None:
        return False

    try:
        return notify(message)

    except Exception as e:
        print(f"[!] Systemd notification error: {e}")
        return False


def watchdog_worker():

    watchdog_usec = os.environ.get("WATCHDOG_USEC")

    if not watchdog_usec:
        return

    try:
        interval = int(watchdog_usec) / 2000000
        interval = max(1.0, interval)

    except (ValueError, TypeError):
        print("[!] Invalid systemd watchdog interval.")
        return

    print(
        f"[+] Systemd watchdog active: "
        f"heartbeat every {interval:.1f}s"
    )

    while running:

        time.sleep(interval)

        if not running:
            break

        # Detect unexpected NFQUEUE worker termination.
        if (
            nfqueue_active
            and nfqueue_thread is not None
            and not nfqueue_thread.is_alive()
        ):
            print(
                "[!] NFQUEUE worker terminated unexpectedly. "
                "Requesting service shutdown."
            )
            os.kill(os.getpid(), signal.SIGTERM)
            return

        systemd_notify("WATCHDOG=1")

# ============================================================
# Splunk HEC Configuration
# ============================================================

SPLUNK_HEC_URL = os.environ.get(
    "SPLUNK_HEC_URL",
    "http://SPLUNK_SERVER:8088/services/collector/event"
)

SPLUNK_HEC_TOKEN = os.environ.get(
    "SPLUNK_HEC_TOKEN",
    ""
)

SPLUNK_INDEX = "net_hunter"
SPLUNK_SOURCETYPE = "net_hunter:alert"


# Exclude the sensor's own Splunk HEC connection from TLS anomaly inspection.
_hec_endpoint = urlsplit(SPLUNK_HEC_URL)
SPLUNK_HEC_PORT = _hec_endpoint.port or (
    443 if _hec_endpoint.scheme == "https" else 80
)
SPLUNK_HEC_IPS = set()

if _hec_endpoint.hostname:
    try:
        for _result in socket.getaddrinfo(
            _hec_endpoint.hostname,
            SPLUNK_HEC_PORT,
            type=socket.SOCK_STREAM
        ):
            SPLUNK_HEC_IPS.add(_result[4][0])
    except OSError as exc:
        print(f"[!] Could not resolve Splunk HEC endpoint: {exc}")


def is_splunk_hec_packet(packet):
    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return False

    ip = packet[IP]
    tcp = packet[TCP]

    return (
        (ip.dst in SPLUNK_HEC_IPS and tcp.dport == SPLUNK_HEC_PORT)
        or
        (ip.src in SPLUNK_HEC_IPS and tcp.sport == SPLUNK_HEC_PORT)
    )


# ============================================================
# Global Queues / State
# ============================================================

packet_queue = queue.Queue()
alert_queue = queue.Queue()

running = True

capture_packets = []
capture_lock = threading.Lock()
capture_start = time.time()

c2_flows = {}
c2_last_alert = {}
c2_lock = threading.Lock()

# TLS TCP stream reassembly and ClientHello inspection
tls_inspector = TLSStreamInspector()

# NFQUEUE enforcement is explicitly opt-in.
NFQUEUE_ENABLED = os.environ.get("NET_HUNTER_ENFORCEMENT", "0") == "1"
NFQUEUE_TARGETS = set()

for _target in os.environ.get("NET_HUNTER_NFQUEUE_TARGETS", "").split(","):
    _target = _target.strip()
    if _target:
        _address = ipaddress.ip_address(_target)
        if _address.version != 4:
            raise ValueError("NFQUEUE currently supports IPv4 targets only")
        NFQUEUE_TARGETS.add(str(_address))

nfqueue_active = False
nfqueue_enforcer = None
nfqueue_thread = None
nfqueue_rules = []
nfqueue_beacon_analyzer = None


# ============================================================
# Shannon Entropy Calculation
# ============================================================

def calculate_entropy(value):

    if not value:
        return 0.0

    probabilities = [
        value.count(char) / len(value)
        for char in set(value)
    ]

    return -sum(
        p * math.log2(p)
        for p in probabilities
        if p > 0
    )


# Backward compatibility
shannon_entropy = calculate_entropy


# ============================================================
# Payload Decoder
# ============================================================

def try_decode_payload(value):

    results = []

    # Base64 decoding
    try:

        padded = value + "=" * (-len(value) % 4)

        decoded = base64.b64decode(
            padded,
            validate=True
        )

        text = decoded.decode("ascii")

        if text and all(32 <= ord(c) < 127 for c in text):

            results.append({
                "encoding": "Base64",
                "decoded": text
            })

    except Exception:
        pass

    # Hexadecimal decoding
    try:

        if len(value) % 2 == 0:

            decoded = binascii.unhexlify(value)
            text = decoded.decode("ascii")

            if text and all(32 <= ord(c) < 127 for c in text):

                results.append({
                    "encoding": "Hex",
                    "decoded": text
                })

    except Exception:
        pass

    return results


# ============================================================
# Alert Output
# ============================================================

def write_local_alert(alert):

    try:

        os.makedirs(
            os.path.dirname(ALERT_FILE),
            exist_ok=True
        )

        with open(ALERT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(alert) + "\n")

    except Exception as e:
        print(f"[!] Local JSON write error: {e}")


def send_to_splunk(alert):

    if requests is None:
        return

    if not SPLUNK_HEC_TOKEN:
        return

    if "SPLUNK_SERVER" in SPLUNK_HEC_URL:
        return

    payload = {
        "host": socket.gethostname(),
        "sourcetype": SPLUNK_SOURCETYPE,
        "index": SPLUNK_INDEX,
        "event": alert
    }

    headers = {
        "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
        "Content-Type": "application/json"
    }

    try:

        response = requests.post(
            SPLUNK_HEC_URL,
            headers=headers,
            json=payload,
            timeout=5,
            verify="/etc/net_hunter/certs/hec.crt"
        )

        if response.status_code not in (200, 201):

            print(
                f"[!] Splunk HEC error: "
                f"{response.status_code} {response.text}"
            )

    except Exception as e:
        print(f"[!] Splunk connection error: {e}")


def alert_worker():

    while running or not alert_queue.empty():

        try:

            alert = alert_queue.get(timeout=1)

            try:
                write_local_alert(alert)
                send_to_splunk(alert)

            finally:
                alert_queue.task_done()

        except queue.Empty:
            continue


def create_alert(alert_type, details):

    alert = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "alert_type": alert_type,
        "sensor": "net_hunter_v5",
        "details": details
    }

    print(
        f"[ALERT] {alert_type}: "
        f"{json.dumps(details)}"
    )

    alert_queue.put(alert)


# ============================================================
# Cleartext Credential Detection
# ============================================================

def detect_cleartext(packet):

    if not packet.haslayer(Raw):
        return

    try:

        payload = bytes(packet[Raw].load).decode(
            "utf-8",
            errors="ignore"
        ).lower()

    except Exception:
        return

    if "username=" in payload or "password=" in payload:

        create_alert(
            "CLEARTEXT_CREDENTIALS",
            {
                "protocol": "HTTP",
                "source": packet[IP].src if packet.haslayer(IP) else None,
                "destination": packet[IP].dst if packet.haslayer(IP) else None,
                "payload_indicator": "username/password"
            }
        )


# ============================================================
# DNS Entropy + Decoder
# ============================================================

def detect_dns(packet):

    if not packet.haslayer(DNSQR):
        return

    try:

        query = packet[DNSQR].qname.decode(
            "utf-8",
            errors="ignore"
        ).rstrip(".")

    except Exception:
        return

    labels = [
        label for label in query.split(".")
        if label
    ]

    if not labels:
        return

    label_entropies = [
        (label, calculate_entropy(label))
        for label in labels
    ]

    suspicious_label, entropy = max(
        label_entropies,
        key=lambda item: item[1]
    )

    if entropy > DNS_TUNNELING_THRESHOLD:

        decoded_results = try_decode_payload(
            suspicious_label
        )

        src = packet[IP].src if packet.haslayer(IP) else None
        dest = packet[IP].dst if packet.haslayer(IP) else None

        if packet.haslayer(UDP):

            transport = "udp"
            dest_port = packet[UDP].dport

        elif packet.haslayer(TCP):

            transport = "tcp"
            dest_port = packet[TCP].dport

        else:

            transport = None
            dest_port = None

        details = {
            "query": query,
            "suspicious_label": suspicious_label,
            "entropy": round(entropy, 4),
            "threshold": DNS_TUNNELING_THRESHOLD,
            "domain_entropy": round(
                calculate_entropy(query), 4
            ),
            "src": src,
            "dest": dest,
            "dest_port": dest_port,
            "transport": transport,
            "record_type": packet[DNSQR].qtype
        }

        if decoded_results:
            details["decoded_payload"] = decoded_results

        create_alert(
            "DNS_TUNNELING_SUSPECTED",
            details
        )


# ============================================================
# HTTP URI Path Entropy Detection
# ============================================================

def detect_http_uri(packet):

    if not packet.haslayer(TCP) or not packet.haslayer(Raw):
        return

    try:

        payload = bytes(packet[Raw].load).decode(
            "latin-1",
            errors="ignore"
        )

        lines = payload.splitlines()

        if not lines:
            return

        parts = lines[0].split()

        if len(parts) < 2:
            return

        method = parts[0].upper()

        if method not in (
            "GET", "POST", "PUT", "DELETE",
            "PATCH", "HEAD", "OPTIONS"
        ):
            return

        uri_path = urlsplit(parts[1]).path

        if len(uri_path) < MIN_HTTP_URI_LENGTH:
            return

        entropy = calculate_entropy(uri_path)

        if entropy > HTTP_URI_ENTROPY_THRESHOLD:

            details = {
                "http_method": method,
                "uri_path": uri_path,
                "entropy": round(entropy, 4),
                "threshold": HTTP_URI_ENTROPY_THRESHOLD,
                "src": packet[IP].src if packet.haslayer(IP) else None,
                "dest": packet[IP].dst if packet.haslayer(IP) else None,
                "dest_port": packet[TCP].dport,
                "transport": "tcp"
            }

            create_alert(
                "HTTP_HIGH_ENTROPY_URI",
                details
            )

    except Exception:
        return


# ============================================================
# C2 Beacon Detection
# ============================================================


def detect_c2(packet):

    if not packet.haslayer(IP):
        return

    # Identify the actual Layer 4 protocol.
    if packet.haslayer(TCP):
        transport = "tcp"
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        transport = "udp"
        dst_port = packet[UDP].dport
    else:
        return

    src = packet[IP].src
    dst = packet[IP].dst

    # Ignore multicast and broadcast traffic.
    if (
        packet[IP].dst.startswith("224.")
        or packet[IP].dst.startswith("239.")
        or packet[IP].dst.endswith(".255")
    ):
        return

    # Exclude common legitimate periodic protocols.
    if transport == "udp" and dst_port in {
        53, 67, 68, 123, 5353, 5355
    }:
        return

    # Avoid treating common infrastructure services as
    # beaconing based only on their packet timing.
    if transport == "tcp" and dst_port in {
        22, 53
    }:
        return

    flow = (src, dst, dst_port, transport)
    now = time.time()

    with c2_lock:

        if flow not in c2_flows:
            c2_flows[flow] = []

        timestamps = c2_flows[flow]
        timestamps.append(now)

        if len(timestamps) > 20:
            timestamps.pop(0)

        # Require at least 4 timestamps.
        if len(timestamps) < 4:
            return

        intervals = [
            timestamps[i] - timestamps[i - 1]
            for i in range(1, len(timestamps))
        ]

        mean_interval = statistics.mean(intervals)

        if mean_interval <= 0:
            return

        stdev = statistics.pstdev(intervals)

        variation = (stdev / mean_interval) * 100

        # Jitter expressed in milliseconds.
        jitter_ms = stdev * 1000

        last_alert = c2_last_alert.get(flow, 0)

        # Timing consistency is a heuristic, not proof of C2.
        if (
            variation < C2_VARIATION_THRESHOLD
            and now - last_alert >= C2_ALERT_COOLDOWN
        ):

            create_alert(
                "C2_BEACON",
                {
                    "source_ip": src,
                    "destination_ip": dst,
                    "destination_port": dst_port,
                    "src": src,
                    "dest": dst,
                    "dest_port": dst_port,
                    "transport": transport,
                    "intervals": [
                        round(x, 3) for x in intervals
                    ],
                    "mean_interval": round(mean_interval, 3),
                    "standard_deviation": round(stdev, 3),
                    "jitter_ms": round(jitter_ms, 3),
                    "variation_percent": round(variation, 3),
                    "threshold_percent": C2_VARIATION_THRESHOLD
                }
            )

            c2_last_alert[flow] = now


# ============================================================
# TLS ClientHello Alert Handling
# ============================================================

def handle_tls_fingerprint(metadata, src, dst, sport, dport):
    details = {
        "source_ip": src,
        "destination_ip": dst,
        "src": src,
        "dest": dst,
        "source_port": sport,
        "destination_port": dport,
        "dest_port": dport,
        "transport": "tcp",
        "sni": metadata.get("sni"),
        "tls_version": metadata.get("tls_version"),
        "fingerprint": metadata.get("fingerprint"),
        "fingerprint_type": metadata.get("fingerprint_type"),
        "cipher_count": metadata.get("cipher_count"),
        "extension_count": metadata.get("extension_count"),
        "alpn_protocols": metadata.get("alpn_protocols", []),
        "anomalies": metadata.get("anomalies", [])
    }

    create_alert("TLS_CLIENT_HELLO", details)

    if metadata.get("suspicious"):
        create_alert("TLS_FINGERPRINT_ANOMALY", details)


# ============================================================
# Packet Processing
# ============================================================

def process_packet(packet):

    with capture_lock:
        capture_packets.append(packet)

    if packet.haslayer(IP):

        detect_cleartext(packet)
        detect_dns(packet)
        detect_http_uri(packet)
        # Queued target traffic is analyzed by the dedicated NFQUEUE analyzer.
        queued_target = (
            nfqueue_active
            and (
                packet[IP].src in NFQUEUE_TARGETS
                or packet[IP].dst in NFQUEUE_TARGETS
            )
        )

        if not queued_target:
            c2_result = beacon_analyzer.observe(packet)

            if c2_result:
                create_alert("C2_MULTI_FEATURE", c2_result)

        # Do not inspect the sensor's own Splunk HEC TLS connection.
        if not is_splunk_hec_packet(packet):
            tls_inspector.inspect(packet, handle_tls_fingerprint)


# ============================================================
# Packet Queue / Async Processing
# ============================================================

def packet_processor():

    while running:

        try:

            packet = packet_queue.get(timeout=1)

            try:
                process_packet(packet)

            finally:
                packet_queue.task_done()

        except queue.Empty:
            continue


def sniff_callback(packet):

    packet_queue.put(packet)


# ============================================================
# Rolling PCAP Writer
# ============================================================

def rotate_capture():

    global capture_packets
    global capture_start

    with capture_lock:

        packets = capture_packets

        capture_packets = []

        capture_start = time.time()

    if not packets:
        return

    os.makedirs(
        CAPTURE_DIR,
        exist_ok=True
    )

    filename = datetime.now().strftime(
        "traffic_%Y%m%d_%H%M.pcap"
    )

    filepath = os.path.join(
        CAPTURE_DIR,
        filename
    )

    try:

        wrpcap(
            filepath,
            packets
        )

        print(
            f"[+] PCAP rotated: "
            f"{filepath} "
            f"({len(packets)} packets)"
        )

    except Exception as e:

        print(
            f"[!] PCAP write error: {e}"
        )


def cleanup_old_captures():

    if not os.path.exists(CAPTURE_DIR):
        return

    cutoff = time.time() - RETENTION_SECONDS

    for filename in os.listdir(CAPTURE_DIR):

        filepath = os.path.join(
            CAPTURE_DIR,
            filename
        )

        if not filename.endswith(".pcap"):
            continue

        try:

            if os.path.getmtime(filepath) < cutoff:

                os.remove(filepath)

                print(
                    f"[+] Removed old capture: "
                    f"{filename}"
                )

        except Exception as e:

            print(
                f"[!] Cleanup error: "
                f"{e}"
            )


def capture_rotation_worker():

    global capture_start

    while running:

        time.sleep(5)

        if time.time() - capture_start >= ROTATION_SECONDS:

            rotate_capture()

            cleanup_old_captures()


# ============================================================
# Signal Handling
# ============================================================

def handle_sigterm(signum, frame):

    print("\n[*] Systemd stop signal received.")

    raise KeyboardInterrupt



# ============================================================
# NFQUEUE Enforcement
# ============================================================

def nfqueue_decision(packet):
    return nfqueue_beacon_analyzer.observe(packet)


def nfqueue_observer(packet, decision, dropped):
    if not decision:
        return

    details = dict(decision)
    details["enforcement_verdict"] = "DROP" if dropped else "ACCEPT"
    create_alert("C2_MULTI_FEATURE", details)


def install_nfqueue_rules():
    global nfqueue_rules

    rules = []

    for target in sorted(NFQUEUE_TARGETS):
        for protocol in ("tcp", "udp"):
            rules.append([
                "-I", "OUTPUT", "-p", protocol, "-d", target,
                "-j", "NFQUEUE", "--queue-num", "5", "--queue-bypass"
            ])
            rules.append([
                "-I", "INPUT", "-p", protocol, "-s", target,
                "-j", "NFQUEUE", "--queue-num", "5", "--queue-bypass"
            ])

    try:
        for rule in rules:
            check = ["iptables", "-C"] + rule[1:]
            result = subprocess.run(
                check,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            # Preserve rules that were already present.
            # Only track rules inserted by this process.
            if result.returncode == 0:
                continue

            subprocess.run(
                ["iptables"] + rule,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True
            )
            nfqueue_rules.append(rule)

    except Exception:
        remove_nfqueue_rules()
        raise


def remove_nfqueue_rules():
    global nfqueue_rules

    for rule in reversed(nfqueue_rules):
        delete_rule = ["iptables", "-D"] + rule[1:]

        # Remove only one rule inserted by this process.
        subprocess.run(
            delete_rule,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

    nfqueue_rules = []


def start_nfqueue_enforcement():
    global nfqueue_enforcer
    global nfqueue_thread
    global nfqueue_beacon_analyzer
    global nfqueue_active

    if not NFQUEUE_ENABLED:
        print("[*] NFQUEUE disabled: monitor-only mode.")
        return

    if not NFQUEUE_TARGETS:
        raise RuntimeError(
            "Enforcement requested but NET_HUNTER_NFQUEUE_TARGETS is empty."
        )

    if not LOCAL_IP or LOCAL_IP == "0.0.0.0":
        raise RuntimeError("Cannot start NFQUEUE without a valid LOCAL_IP.")

    nfqueue_beacon_analyzer = BeaconAnalyzer(local_ips={LOCAL_IP})

    nfqueue_enforcer = NFQueueEnforcer(
        queue_num=5,
        enforce=True,
        confidence_threshold=0.90,
        blocked_destinations=NFQUEUE_TARGETS,
        decision_callback=nfqueue_decision,
        packet_callback=nfqueue_observer
    )

    nfqueue_thread = threading.Thread(
        target=nfqueue_enforcer.start,
        name="net-hunter-nfqueue",
        daemon=True
    )
    nfqueue_thread.start()

    if not nfqueue_enforcer.ready.wait(timeout=5):
        nfqueue_enforcer.stop()
        raise RuntimeError("NFQUEUE failed to bind within five seconds.")

    try:
        install_nfqueue_rules()
        nfqueue_active = True
    except Exception:
        nfqueue_enforcer.stop()
        nfqueue_thread.join(timeout=3)
        raise

    print(
        "[+] NFQUEUE enforcement active for:",
        ", ".join(sorted(NFQUEUE_TARGETS))
    )


def stop_nfqueue_enforcement():
    global nfqueue_active

    nfqueue_active = False

    # Remove rules before unbinding the queue.
    remove_nfqueue_rules()

    if nfqueue_enforcer:
        nfqueue_enforcer.stop()

    if nfqueue_thread and nfqueue_thread.is_alive():
        nfqueue_thread.join(timeout=3)


# ============================================================
# Main
# ============================================================

def main():

    global running

    # Correct SIGTERM registration
    signal.signal(signal.SIGTERM, handle_sigterm)

    print("=" * 60)
    print("Net Hunter v5.0")
    print("TLS Fingerprinting + Multi-Feature C2 Detection")
    print("=" * 60)

    print(f"[*] Interface: {INTERFACE}")
    print(f"[*] Capture directory: {CAPTURE_DIR}")
    print(f"[*] Alert file: {ALERT_FILE}")

    os.makedirs(
        CAPTURE_DIR,
        exist_ok=True
    )

    # Start asynchronous packet processor
    processor = threading.Thread(
        target=packet_processor,
        daemon=True
    )

    processor.start()

    # Start alert/Splunk worker
    alerts = threading.Thread(
        target=alert_worker,
        daemon=True
    )

    alerts.start()

    # Start PCAP rotation worker
    rotation = threading.Thread(
        target=capture_rotation_worker,
        daemon=True
    )

    rotation.start()

    # Start systemd watchdog heartbeat
    watchdog = threading.Thread(
        target=watchdog_worker,
        daemon=True
    )

    watchdog.start()

    print(f"[*] Local IP: {LOCAL_IP}")
    print("[+] Net Hunter v5.0 is now listening...")

    try:

        start_nfqueue_enforcement()

        # Notify systemd only after optional NFQUEUE setup succeeds.
        systemd_notify("READY=1")

        sniff(
            iface=INTERFACE,
            prn=sniff_callback,
            store=0
        )

    except KeyboardInterrupt:

        print("\n[*] Stopping Net Hunter...")

    except Exception as e:

        print(f"[!] Sniffer error: {e}")

    finally:

        systemd_notify("STOPPING=1")

        stop_nfqueue_enforcement()
        running = False

        time.sleep(2)

        rotate_capture()

        cleanup_old_captures()

        print("[+] Net Hunter stopped.")


if __name__ == "__main__":
    main()
