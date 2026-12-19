from __future__ import annotations

import json
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from net_ids.cli import EXPECTED_ATTACK_RULES, main
from net_ids.config import load_rules
from net_ids.detectors import shannon_entropy
from net_ids.engine import DetectionEngine
from net_ids.pcap_gen import (
    generate_attack_packets,
    generate_benign_packets,
    generate_sample_pcaps,
)
from net_ids.reporters import format_cef, format_json, format_markdown


def test_shannon_entropy_distinguishes_normal_vs_random() -> None:
    assert shannon_entropy("www") < 1.5
    assert shannon_entropy("a9f4k2m8q7w3x1z6c5v0b2n4r8t9y1u3") > 4.0


def test_benign_traffic_produces_zero_false_positives() -> None:
    engine = DetectionEngine(load_rules())
    result = engine.analyze_packets(generate_benign_packets(), source="benign")
    assert result.packets_analyzed > 0
    assert result.alerts == []


def test_all_seven_attack_rules_detected_in_mixed_capture(tmp_path: Path) -> None:
    paths = generate_sample_pcaps(tmp_path)
    engine = DetectionEngine(load_rules())
    result = engine.analyze_pcap(paths["mixed"])

    triggered = {a.rule_id for a in result.alerts}
    assert EXPECTED_ATTACK_RULES.issubset(triggered)
    assert len(result.mitre_summary()) >= 5


def test_cleartext_credentials_are_redacted_in_alerts() -> None:
    engine = DetectionEngine(load_rules())
    result = engine.analyze_packets(generate_attack_packets(), source="attacks")
    cred_alerts = [a for a in result.alerts if a.rule_id == "NID-005"]
    assert len(cred_alerts) >= 2
    serialized = format_json(result)
    assert "Sup3rLabPass!" not in serialized
    assert "LabFtpSecret99" not in serialized
    assert "[REDACTED]" in serialized


def test_arp_spoof_ignores_identical_mac_replies() -> None:
    pkt1 = Ether(src="aa:bb:cc:00:00:01") / ARP(
        op=2, psrc="10.0.0.1", hwsrc="aa:bb:cc:00:00:01", pdst="10.0.0.5"
    )
    pkt2 = Ether(src="aa:bb:cc:00:00:01") / ARP(
        op=2, psrc="10.0.0.1", hwsrc="aa:bb:cc:00:00:01", pdst="10.0.0.6"
    )
    pkt1.time = 100.0
    pkt2.time = 101.0
    result = DetectionEngine().analyze_packets([pkt1, pkt2])
    assert result.alerts == []


def test_single_high_entropy_dns_query_does_not_false_alarm() -> None:
    pkt = (
        IP(src="10.0.0.5", dst="10.0.0.53")
        / UDP(sport=50000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="a9f4k2m8q7w3x1z6c5v0b2n4r8t9y1u3.cdn.example.com"))
    )
    pkt.time = 100.0
    result = DetectionEngine().analyze_packets([pkt])
    assert result.alerts == []


def test_http_form_password_detected_and_redacted() -> None:
    pkt = (
        IP(src="10.0.0.9", dst="10.0.0.20")
        / TCP(sport=45000, dport=80, flags="PA")
        / Raw(load=b"POST /login HTTP/1.1\r\n\r\nuser=alice&password=MySecretValue123")
    )
    pkt.time = 200.0
    result = DetectionEngine().analyze_packets([pkt])
    assert len(result.alerts) == 1
    assert result.alerts[0].rule_id == "NID-005"
    assert "MySecretValue123" not in format_json(result)


def test_reporters_output_valid_json_cef_and_markdown() -> None:
    result = DetectionEngine().analyze_packets(generate_attack_packets(), source="unit")

    parsed = json.loads(format_json(result))
    assert parsed["total_alerts"] == len(result.alerts)
    assert parsed["severity_counts"]["critical"] >= 1

    cef_lines = format_cef(result).splitlines()
    assert len(cef_lines) == len(result.alerts)
    assert all(line.startswith("CEF:0|NetIDS|NetworkIDS|1.0|") for line in cef_lines)

    md = format_markdown(result)
    assert "## MITRE ATT&CK Coverage" in md
    assert "`T1557.002`" in md


def test_cli_benchmark_and_analyze_e2e(tmp_path: Path) -> None:
    assert main(["benchmark"]) == 0
    assert main(["generate-samples", "--out-dir", str(tmp_path)]) == 0
    report = tmp_path / "incident.md"
    exit_code = main(
        [
            "analyze",
            str(tmp_path / "mixed_enterprise.pcap"),
            "--format",
            "markdown",
            "--out",
            str(report),
            "--fail-on-alert",
        ]
    )
    assert exit_code == 2
    assert report.is_file()
    assert "ARP Spoofing" in report.read_text(encoding="utf-8")
