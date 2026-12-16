from __future__ import annotations

import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from scapy.packet import Packet
from scapy.utils import PcapReader

from net_ids.config import load_rules
from net_ids.detectors import (
    ArpSpoofDetector,
    AuthBruteForceDetector,
    BaseDetector,
    C2BeaconingDetector,
    CleartextCredentialDetector,
    DnsTunnelingDetector,
    PortScanDetector,
)
from net_ids.models import Alert, ScanResult


class DetectionEngine:
    def __init__(self, rules: dict[str, Any] | None = None) -> None:
        self.rules = rules if rules is not None else load_rules()

    def _build_detectors(self) -> list[BaseDetector]:
        return [
            PortScanDetector(self.rules["port_scan"]),
            ArpSpoofDetector(self.rules["arp_spoof"]),
            DnsTunnelingDetector(self.rules["dns_tunneling"]),
            C2BeaconingDetector(self.rules["c2_beaconing"]),
            CleartextCredentialDetector(self.rules["cleartext_creds"]),
            AuthBruteForceDetector(self.rules["auth_bruteforce"]),
        ]

    def analyze_packets(self, packets: Iterable[Packet], source: str = "memory") -> ScanResult:
        detectors = self._build_detectors()
        alerts: list[Alert] = []
        count = 0
        start = time.perf_counter()

        for pkt in packets:
            count += 1
            ts = float(getattr(pkt, "time", time.time()))
            for detector in detectors:
                alerts.extend(detector.process(pkt, ts))

        for detector in detectors:
            alerts.extend(detector.finalize())

        alerts.sort(key=lambda a: (a.timestamp, a.rule_id))
        elapsed = time.perf_counter() - start
        return ScanResult(
            source=source,
            packets_analyzed=count,
            duration_seconds=elapsed,
            alerts=alerts,
        )

    def analyze_pcap(self, pcap_path: str | Path) -> ScanResult:
        path = Path(pcap_path)
        if not path.is_file():
            raise FileNotFoundError(f"PCAP file not found: {path}")
        with PcapReader(str(path)) as reader:
            return self.analyze_packets(reader, source=str(path))
