from __future__ import annotations

import base64
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap


def _stamp(pkt: Packet, ts: float) -> Packet:
    if not pkt.haslayer(Ether):
        pkt = Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:00:00:01") / pkt
    pkt.time = ts
    return pkt


def generate_benign_packets(base_ts: float = 1_766_700_000.0) -> list[Packet]:
    """Generate realistic normal enterprise traffic expected to produce 0 alerts."""
    packets: list[Packet] = []
    t = base_ts

    # Stable ARP bindings (gateway + servers)
    stable_hosts = [
        ("10.10.1.1", "aa:bb:cc:00:00:01"),
        ("10.10.1.10", "aa:bb:cc:00:00:10"),
        ("10.10.1.20", "aa:bb:cc:00:00:20"),
    ]
    for ip_addr, mac in stable_hosts:
        for _ in range(2):
            packets.append(
                _stamp(
                    Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
                    / ARP(op=2, psrc=ip_addr, hwsrc=mac, pdst="10.10.1.50"),
                    t,
                )
            )
            t += 1.5

    # Normal DNS queries (short, normal-entropy hostnames)
    normal_domains = [
        "www.google.com",
        "api.github.com",
        "docs.python.org",
        "aws.amazon.com",
        "status.cloudflare.com",
        "packages.ubuntu.com",
    ]
    for idx, domain in enumerate(normal_domains):
        packets.append(
            _stamp(
                IP(src="10.10.1.50", dst="10.10.1.53")
                / UDP(sport=51000 + idx, dport=53)
                / DNS(rd=1, qd=DNSQR(qname=domain)),
                t,
            )
        )
        t += 0.7

    # Irregular HTTPS browsing (high jitter, not periodic C2)
    browsing_gaps = [0.2, 4.8, 0.5, 19.3, 1.1, 31.4, 0.3, 9.7]
    for idx, gap in enumerate(browsing_gaps):
        t += gap
        packets.append(
            _stamp(
                IP(src="10.10.1.50", dst="93.184.216.34")
                / TCP(sport=42000 + idx, dport=443, flags="S"),
                t,
            )
        )

    # Normal unauthenticated HTTP health probe (no credentials)
    packets.append(
        _stamp(
            IP(src="10.10.1.50", dst="10.10.1.20")
            / TCP(sport=43001, dport=80, flags="PA")
            / Raw(load=b"GET /healthz HTTP/1.1\r\nHost: internal.local\r\n\r\n"),
            t + 1.0,
        )
    )
    return packets


def generate_attack_packets(base_ts: float = 1_766_700_200.0) -> list[Packet]:
    """Generate synthetic attack packets covering all 6 MITRE ATT&CK detection rules."""
    packets: list[Packet] = []
    t = base_ts

    # 1. NID-001: TCP SYN Port Scan (20 unique ports)
    for port in range(20, 40):
        packets.append(
            _stamp(
                IP(src="198.51.100.25", dst="10.10.1.20")
                / TCP(sport=55000 + port, dport=port, flags="S"),
                t,
            )
        )
        t += 0.1

    # 1b. NID-001B: TCP Stealth Xmas Scan (6 packets)
    for port in [80, 443, 445, 3306, 5432, 8080]:
        packets.append(
            _stamp(
                IP(src="198.51.100.26", dst="10.10.1.20")
                / TCP(sport=56000 + port, dport=port, flags="FPU"),
                t,
            )
        )
        t += 0.1

    # 2. NID-002: ARP Spoofing on gateway 10.10.1.1
    packets.append(
        _stamp(
            Ether(src="aa:bb:cc:00:00:01", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=2, psrc="10.10.1.1", hwsrc="aa:bb:cc:00:00:01", pdst="10.10.1.50"),
            t,
        )
    )
    t += 1.0
    packets.append(
        _stamp(
            Ether(src="de:ad:be:ef:13:37", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=2, psrc="10.10.1.1", hwsrc="de:ad:be:ef:13:37", pdst="10.10.1.50"),
            t,
        )
    )
    t += 1.0

    # 3. NID-003: High-entropy DNS Tunneling / Exfiltration (5 chunks)
    tunnel_chunks = [
        "a9f4k2m8q7w3x1z6c5v0b2n4r8t9y1u3p7",
        "k3j8h2g5f9d1s4a7q0w6e8r2t5y9u1i3o7",
        "z8x4c1v6b9n2m5l0k7j3h8g2f4d6s1a9q2",
        "p5o9i2u7y4t1r8e3w6q0a2s5d8f1g4h7j9",
        "m1n6b2v8c4x9z3l7k5j0h2g8f6d1s9a4q3",
    ]
    for idx, chunk in enumerate(tunnel_chunks):
        packets.append(
            _stamp(
                IP(src="10.10.1.77", dst="10.10.1.53")
                / UDP(sport=52000 + idx, dport=53)
                / DNS(rd=1, qd=DNSQR(qname=f"{chunk}.exfil.badc2.example")),
                t,
            )
        )
        t += 0.4

    # 4. NID-004: Periodic C2 Beaconing (8 callbacks every ~10s +/- 0.2s)
    beacon_t = t
    jitter_offsets = [0.0, 10.1, 20.0, 30.2, 40.1, 50.0, 60.2, 70.1]
    for idx, offset in enumerate(jitter_offsets):
        packets.append(
            _stamp(
                IP(src="10.10.1.88", dst="203.0.113.99")
                / TCP(sport=49000 + idx, dport=8443, flags="S"),
                beacon_t + offset,
            )
        )

    # 5. NID-005: Cleartext HTTP Basic Auth + FTP USER/PASS
    b64_token = base64.b64encode(b"netadmin:Sup3rLabPass!").decode("ascii")
    http_payload = (
        f"GET /admin HTTP/1.1\r\nHost: 10.10.1.20\r\nAuthorization: Basic {b64_token}\r\n\r\n"
    ).encode("ascii")
    packets.append(
        _stamp(
            IP(src="10.10.1.60", dst="10.10.1.20")
            / TCP(sport=44100, dport=80, flags="PA")
            / Raw(load=http_payload),
            t + 2.0,
        )
    )
    packets.append(
        _stamp(
            IP(src="10.10.1.61", dst="10.10.1.21")
            / TCP(sport=44200, dport=21, flags="PA")
            / Raw(load=b"USER backupops\r\n"),
            t + 2.5,
        )
    )
    packets.append(
        _stamp(
            IP(src="10.10.1.61", dst="10.10.1.21")
            / TCP(sport=44200, dport=21, flags="PA")
            / Raw(load=b"PASS LabFtpSecret99\r\n"),
            t + 2.8,
        )
    )

    # 6. NID-006: SSH Brute-Force Burst (14 attempts in ~7s)
    brute_t = t + 5.0
    for idx in range(14):
        packets.append(
            _stamp(
                IP(src="198.51.100.88", dst="10.10.1.10")
                / TCP(sport=60000 + idx, dport=22, flags="S"),
                brute_t + (idx * 0.5),
            )
        )

    return packets


def generate_sample_pcaps(out_dir: str | Path) -> dict[str, Path]:
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    benign = generate_benign_packets()
    attacks = generate_attack_packets()
    mixed = sorted([*benign, *attacks], key=lambda p: float(p.time))

    paths = {
        "benign": target / "benign.pcap",
        "attacks": target / "attacks_only.pcap",
        "mixed": target / "mixed_enterprise.pcap",
    }
    wrpcap(str(paths["benign"]), benign)
    wrpcap(str(paths["attacks"]), attacks)
    wrpcap(str(paths["mixed"]), mixed)
    return paths
