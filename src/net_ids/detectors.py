from __future__ import annotations

import base64
import ipaddress
import math
import re
import statistics
from collections import defaultdict, deque
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP
from scapy.packet import Packet, Raw

from net_ids.models import Alert


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class BaseDetector:
    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        raise NotImplementedError

    def finalize(self) -> list[Alert]:
        return []


class PortScanDetector(BaseDetector):
    """Detects TCP SYN sweeps and stealth FIN/Xmas/Null scans (MITRE T1046)."""

    SYN_ONLY = 0x02
    FIN_ONLY = 0x01
    XMAS_FLAGS = 0x29  # FIN + PSH + URG
    NULL_FLAGS = 0x00

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.syn_threshold = int(cfg["syn_unique_ports_threshold"])
        self.stealth_threshold = int(cfg["stealth_flags_threshold"])
        self.window = float(cfg["window_seconds"])
        self._syn_events: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._stealth_events: dict[tuple[str, str], deque[tuple[float, int, str]]] = defaultdict(
            deque
        )
        self._alerted_syn: set[tuple[str, str]] = set()
        self._alerted_stealth: set[tuple[str, str]] = set()

    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return []
        ip = pkt[IP]
        tcp = pkt[TCP]
        flags = int(tcp.flags)
        key = (ip.src, ip.dst)
        alerts: list[Alert] = []

        if flags == self.SYN_ONLY:
            q = self._syn_events[key]
            q.append((ts, int(tcp.dport)))
            while q and (ts - q[0][0]) > self.window:
                q.popleft()
            unique_ports = {p for _, p in q}
            if len(unique_ports) >= self.syn_threshold and key not in self._alerted_syn:
                self._alerted_syn.add(key)
                alerts.append(
                    Alert(
                        rule_id="NID-001",
                        title="TCP SYN Port Scan Detected",
                        severity="high",
                        mitre_tactic="Discovery",
                        mitre_technique="T1046",
                        src_ip=ip.src,
                        dst_ip=ip.dst,
                        timestamp=ts,
                        summary=(
                            f"{ip.src} probed {len(unique_ports)} unique TCP ports on {ip.dst} "
                            f"within {self.window:.0f}s."
                        ),
                        evidence={
                            "scan_type": "SYN",
                            "unique_ports": len(unique_ports),
                            "sample_ports": sorted(unique_ports)[:10],
                        },
                    )
                )
        elif flags in (self.FIN_ONLY, self.XMAS_FLAGS, self.NULL_FLAGS):
            scan_label = {
                self.FIN_ONLY: "FIN",
                self.XMAS_FLAGS: "Xmas",
                self.NULL_FLAGS: "Null",
            }[flags]
            sq = self._stealth_events[key]
            sq.append((ts, int(tcp.dport), scan_label))
            while sq and (ts - sq[0][0]) > self.window:
                sq.popleft()
            if len(sq) >= self.stealth_threshold and key not in self._alerted_stealth:
                self._alerted_stealth.add(key)
                alerts.append(
                    Alert(
                        rule_id="NID-001B",
                        title=f"TCP Stealth {scan_label} Scan Detected",
                        severity="high",
                        mitre_tactic="Discovery",
                        mitre_technique="T1046",
                        src_ip=ip.src,
                        dst_ip=ip.dst,
                        timestamp=ts,
                        summary=(
                            f"{ip.src} sent {len(sq)} stealth {scan_label} scan packets "
                            f"to {ip.dst}."
                        ),
                        evidence={
                            "scan_type": scan_label,
                            "packet_count": len(sq),
                            "sample_ports": sorted({p for _, p, _ in sq})[:10],
                        },
                    )
                )
        return alerts


class ArpSpoofDetector(BaseDetector):
    """Detects ARP cache poisoning via IP-to-MAC ownership conflicts (MITRE T1557.002)."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.enabled = bool(cfg["enabled"])
        self.min_changes = int(cfg["min_mac_changes"])
        self._ip_to_mac: dict[str, str] = {}
        self._conflict_counts: dict[str, int] = defaultdict(int)
        self._alerted_pairs: set[tuple[str, str]] = set()

    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        if not self.enabled or not pkt.haslayer(ARP):
            return []
        arp = pkt[ARP]
        if int(arp.op) != 2:  # ARP is-at reply
            return []
        ip_addr = str(arp.psrc)
        mac_addr = str(arp.hwsrc).lower()
        if not ip_addr:
            return []
        try:
            if ipaddress.ip_address(ip_addr).is_unspecified:
                return []
        except ValueError:
            return []

        known_mac = self._ip_to_mac.get(ip_addr)
        if known_mac is None:
            self._ip_to_mac[ip_addr] = mac_addr
            return []

        if known_mac != mac_addr:
            self._conflict_counts[ip_addr] += 1
            pair = (ip_addr, mac_addr)
            if (
                self._conflict_counts[ip_addr] >= self.min_changes
                and pair not in self._alerted_pairs
            ):
                self._alerted_pairs.add(pair)
                return [
                    Alert(
                        rule_id="NID-002",
                        title="ARP Spoofing / MAC Conflict Detected",
                        severity="critical",
                        mitre_tactic="Credential Access / Collection",
                        mitre_technique="T1557.002",
                        src_ip=ip_addr,
                        dst_ip=str(arp.pdst),
                        timestamp=ts,
                        summary=(
                            f"ARP reply claimed {ip_addr} moved from {known_mac} to {mac_addr}."
                        ),
                        evidence={
                            "spoofed_ip": ip_addr,
                            "original_mac": known_mac,
                            "spoofed_mac": mac_addr,
                        },
                    )
                ]
        return []


class DnsTunnelingDetector(BaseDetector):
    """Detects DNS tunneling/exfiltration via subdomain entropy & length (MITRE T1071.004)."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.min_entropy = float(cfg["min_entropy"])
        self.min_label_len = int(cfg["min_label_length"])
        self.min_queries = int(cfg["min_suspicious_queries"])
        self._hits: dict[tuple[str, str], list[tuple[float, str, float]]] = defaultdict(list)
        self._alerted: set[tuple[str, str]] = set()

    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        if not (pkt.haslayer(IP) and pkt.haslayer(DNS) and pkt.haslayer(DNSQR)):
            return []
        dns = pkt[DNS]
        if int(dns.qr) != 0:  # Only inspect queries
            return []
        raw_qname = pkt[DNSQR].qname
        qname = (
            raw_qname.decode("utf-8", errors="ignore")
            if isinstance(raw_qname, bytes)
            else str(raw_qname)
        ).rstrip(".")
        labels = [lbl for lbl in qname.split(".") if lbl]
        if len(labels) < 3:
            return []

        subdomain = labels[0]
        base_domain = ".".join(labels[-2:]).lower()
        ent = shannon_entropy(subdomain)
        if len(subdomain) >= self.min_label_len and ent >= self.min_entropy:
            ip = pkt[IP]
            key = (ip.src, base_domain)
            self._hits[key].append((ts, qname, round(ent, 2)))
            if len(self._hits[key]) >= self.min_queries and key not in self._alerted:
                self._alerted.add(key)
                samples = [q for _, q, _ in self._hits[key][:3]]
                max_ent = max(e for _, _, e in self._hits[key])
                return [
                    Alert(
                        rule_id="NID-003",
                        title="Suspected DNS Tunneling / Exfiltration",
                        severity="high",
                        mitre_tactic="Command and Control / Exfiltration",
                        mitre_technique="T1071.004",
                        src_ip=ip.src,
                        dst_ip=ip.dst,
                        timestamp=ts,
                        summary=(
                            f"{ip.src} issued {len(self._hits[key])} high-entropy DNS queries "
                            f"(max entropy {max_ent:.2f}) to {base_domain}."
                        ),
                        evidence={
                            "base_domain": base_domain,
                            "suspicious_query_count": len(self._hits[key]),
                            "max_entropy": max_ent,
                            "sample_queries": samples,
                        },
                    )
                ]
        return []


class C2BeaconingDetector(BaseDetector):
    """Detects periodic C2 callbacks using inter-arrival jitter CV (MITRE T1071)."""

    SYN_ONLY = 0x02

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.min_conns = int(cfg["min_connections"])
        self.min_interval = float(cfg["min_interval_seconds"])
        self.max_interval = float(cfg["max_interval_seconds"])
        self.max_cv = float(cfg["max_jitter_cv"])
        self._flows: dict[tuple[str, str, int], list[float]] = defaultdict(list)

    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return []
        tcp = pkt[TCP]
        if int(tcp.flags) != self.SYN_ONLY:
            return []
        ip = pkt[IP]
        self._flows[(ip.src, ip.dst, int(tcp.dport))].append(ts)
        return []

    def finalize(self) -> list[Alert]:
        alerts: list[Alert] = []
        for (src, dst, dport), times in self._flows.items():
            if len(times) < self.min_conns:
                continue
            times.sort()
            intervals = [times[i + 1] - times[i] for i in range(len(times) - 1)]
            valid = [dt for dt in intervals if self.min_interval <= dt <= self.max_interval]
            if len(valid) < (self.min_conns - 1):
                continue
            mean_dt = statistics.mean(valid)
            stdev_dt = statistics.pstdev(valid)
            cv = stdev_dt / mean_dt if mean_dt > 0 else 1.0
            if cv <= self.max_cv:
                alerts.append(
                    Alert(
                        rule_id="NID-004",
                        title="Periodic C2 Beaconing Pattern Detected",
                        severity="high",
                        mitre_tactic="Command and Control",
                        mitre_technique="T1071",
                        src_ip=src,
                        dst_ip=dst,
                        timestamp=times[-1],
                        summary=(
                            f"{src} beaconed to {dst}:{dport} {len(times)} times "
                            f"(mean interval {mean_dt:.2f}s, jitter CV {cv:.3f})."
                        ),
                        evidence={
                            "dst_port": dport,
                            "connection_count": len(times),
                            "mean_interval_seconds": round(mean_dt, 2),
                            "jitter_cv": round(cv, 4),
                        },
                    )
                )
        return alerts


class CleartextCredentialDetector(BaseDetector):
    """Detects cleartext credentials in HTTP Basic Auth, FTP, and form posts (MITRE T1552)."""

    BASIC_AUTH_RE = re.compile(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,})", re.IGNORECASE)
    FTP_PASS_RE = re.compile(r"(?:^|\r\n)PASS\s+\S+", re.IGNORECASE)
    FTP_USER_RE = re.compile(r"(?:^|\r\n)USER\s+(\S+)", re.IGNORECASE)
    FORM_PASS_RE = re.compile(r"(?:^|&)(?:password|passwd|pwd)=([^&\s]+)", re.IGNORECASE)

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.enabled = bool(cfg["enabled"])
        self.monitored_ports = {int(p) for p in cfg["monitored_ports"]}
        self._ftp_users: dict[tuple[str, str], str] = {}
        self._alerted: set[tuple[str, str, str]] = set()

    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        if not self.enabled or not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return []
        tcp = pkt[TCP]
        dport = int(tcp.dport)
        if dport not in self.monitored_ports:
            return []

        payload = bytes(pkt[Raw].load).decode("utf-8", errors="ignore")
        ip = pkt[IP]
        alerts: list[Alert] = []

        # 1. HTTP Basic Authorization
        basic_match = self.BASIC_AUTH_RE.search(payload)
        if basic_match:
            token = basic_match.group(1)
            try:
                decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
            except Exception:
                decoded = ""
            if ":" in decoded:
                username = decoded.split(":", 1)[0]
                key = (ip.src, ip.dst, f"http-basic:{username}")
                if key not in self._alerted:
                    self._alerted.add(key)
                    alerts.append(
                        Alert(
                            rule_id="NID-005",
                            title="Cleartext HTTP Basic Auth Credentials Exposed",
                            severity="critical",
                            mitre_tactic="Credential Access",
                            mitre_technique="T1552",
                            src_ip=ip.src,
                            dst_ip=ip.dst,
                            timestamp=ts,
                            summary=(
                                f"Cleartext HTTP Basic Auth for user '{username}' sent from "
                                f"{ip.src} to {ip.dst}:{dport}."
                            ),
                            evidence={
                                "protocol": "HTTP-Basic",
                                "dst_port": dport,
                                "username": username,
                                "secret": "[REDACTED]",
                            },
                        )
                    )

        # 2. FTP / POP3 USER + PASS
        user_match = self.FTP_USER_RE.search(payload)
        if user_match:
            self._ftp_users[(ip.src, ip.dst)] = user_match.group(1)
        if self.FTP_PASS_RE.search(payload):
            username = self._ftp_users.get((ip.src, ip.dst), "unknown")
            key = (ip.src, ip.dst, f"ftp-pass:{username}")
            if key not in self._alerted:
                self._alerted.add(key)
                alerts.append(
                    Alert(
                        rule_id="NID-005",
                        title="Cleartext FTP/Auth Password Transmitted",
                        severity="critical",
                        mitre_tactic="Credential Access",
                        mitre_technique="T1552",
                        src_ip=ip.src,
                        dst_ip=ip.dst,
                        timestamp=ts,
                        summary=(
                            f"Cleartext PASS command for user '{username}' sent from "
                            f"{ip.src} to {ip.dst}:{dport}."
                        ),
                        evidence={
                            "protocol": "FTP/Cleartext",
                            "dst_port": dport,
                            "username": username,
                            "secret": "[REDACTED]",
                        },
                    )
                )

        # 3. Cleartext HTTP form password field
        if dport in (80, 8080) and self.FORM_PASS_RE.search(payload):
            key = (ip.src, ip.dst, f"http-form:{dport}")
            if key not in self._alerted:
                self._alerted.add(key)
                alerts.append(
                    Alert(
                        rule_id="NID-005",
                        title="Cleartext Password in HTTP Request Body",
                        severity="high",
                        mitre_tactic="Credential Access",
                        mitre_technique="T1552",
                        src_ip=ip.src,
                        dst_ip=ip.dst,
                        timestamp=ts,
                        summary=(
                            f"Unencrypted password field observed from "
                            f"{ip.src} to {ip.dst}:{dport}."
                        ),
                        evidence={
                            "protocol": "HTTP-Form",
                            "dst_port": dport,
                            "secret": "[REDACTED]",
                        },
                    )
                )

        return alerts


class AuthBruteForceDetector(BaseDetector):
    """Detects high-rate authentication connection bursts on SSH/RDP/FTP/Telnet (MITRE T1110)."""

    SYN_ONLY = 0x02

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.target_ports = {int(p) for p in cfg["target_ports"]}
        self.min_attempts = int(cfg["min_attempts"])
        self.window = float(cfg["window_seconds"])
        self._attempts: dict[tuple[str, str, int], deque[float]] = defaultdict(deque)
        self._alerted: set[tuple[str, str, int]] = set()

    def process(self, pkt: Packet, ts: float) -> list[Alert]:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return []
        tcp = pkt[TCP]
        dport = int(tcp.dport)
        if int(tcp.flags) != self.SYN_ONLY or dport not in self.target_ports:
            return []

        ip = pkt[IP]
        key = (ip.src, ip.dst, dport)
        q = self._attempts[key]
        q.append(ts)
        while q and (ts - q[0]) > self.window:
            q.popleft()

        if len(q) >= self.min_attempts and key not in self._alerted:
            self._alerted.add(key)
            return [
                Alert(
                    rule_id="NID-006",
                    title="Authentication Service Brute-Force Burst",
                    severity="high",
                    mitre_tactic="Credential Access",
                    mitre_technique="T1110",
                    src_ip=ip.src,
                    dst_ip=ip.dst,
                    timestamp=ts,
                    summary=(
                        f"{ip.src} initiated {len(q)} connection attempts to {ip.dst}:{dport} "
                        f"within {self.window:.0f}s."
                    ),
                    evidence={
                        "dst_port": dport,
                        "attempts_in_window": len(q),
                        "window_seconds": self.window,
                    },
                )
            ]
        return []
