# Net-IDS — Network Intrusion Detection & PCAP Threat Hunting Engine

Lightweight, streaming **Python + Scapy** network intrusion detection and PCAP threat hunting engine mapped to **MITRE ATT&CK**, featuring YAML-configurable thresholds, automated credential redaction, SIEM-ready **CEF / JSON / Markdown** incident reporting, and a deterministic synthetic attack/benign PCAP benchmark suite.

## Detection Architecture

```mermaid
flowchart LR
    PCAP["PCAP / Capture Stream\n(Scapy PcapReader)"] --> Engine["DetectionEngine\n(Single-Pass Streaming)"]
    Rules["YAML Rules\n(rules/default_rules.yaml)"] --> Engine

    subgraph Detectors["6 Stateful MITRE ATT&CK Detectors"]
        D1["NID-001 / 001B\nSYN & Stealth Port Scans\n(T1046)"]
        D2["NID-002\nARP Spoofing / MAC Conflict\n(T1557.002)"]
        D3["NID-003\nDNS Tunneling Entropy\n(T1071.004)"]
        D4["NID-004\nC2 Periodic Beaconing CV\n(T1071)"]
        D5["NID-005\nCleartext Creds + Redaction\n(T1552)"]
        D6["NID-006\nSSH/RDP/FTP Brute Force\n(T1110)"]
    end

    Engine --> Detectors --> Reports["Alert Reporters\nText | JSON | ArcSight CEF | Markdown"]
```

## Detection Matrix (MITRE ATT&CK)

| Rule ID | Detection | Signal / Heuristic | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| `NID-001` | TCP SYN Port Scan | Unique destination ports per `(src, dst)` in sliding window | High | `T1046` |
| `NID-001B` | Stealth FIN / Xmas / Null Scan | Anomalous TCP flag combinations (`0x01`, `0x29`, `0x00`) | High | `T1046` |
| `NID-002` | ARP Cache Poisoning | IP-to-MAC ownership flip across ARP reply frames | Critical | `T1557.002` |
| `NID-003` | DNS Tunneling / Exfiltration | Leftmost subdomain Shannon entropy (`>= 3.6`) + length (`>= 28`) burst | High | `T1071.004` |
| `NID-004` | Periodic C2 Beaconing | Low inter-arrival jitter coefficient of variation (`CV <= 0.15`) | High | `T1071` |
| `NID-005` | Cleartext Credentials | HTTP Basic Auth, FTP `USER`/`PASS`, HTTP form passwords (auto-redacted) | Critical / High | `T1552` |
| `NID-006` | Auth Brute-Force Burst | High-rate SYN bursts targeting `22`, `3389`, `21`, `23` | High | `T1110` |

## Quickstart (< 1 Minute)

```bash
pip install -e ".[dev]"

# 1. Run automated Precision / Recall / False-Positive benchmark
net-ids benchmark --rules rules/default_rules.yaml

# 2. Generate synthetic benign & enterprise attack PCAPs
net-ids generate-samples --out-dir samples

# 3. Analyze mixed capture in Text, ArcSight CEF, JSON, or Markdown
net-ids analyze samples/mixed_enterprise.pcap --format text
net-ids analyze samples/mixed_enterprise.pcap --format cef
net-ids analyze samples/mixed_enterprise.pcap --format markdown --out reports/incident.md
```

## Development & Security Checks

```bash
ruff check src tests
bandit -r src -ll
pytest
```

## Verified Benchmark Results (`net-ids benchmark`)

| Metric | Measured Result |
|---|---|
| Rules Matched (`mixed_enterprise.pcap`) | **7/7** (`NID-001`, `NID-001B`, `NID-002`, `NID-003`, `NID-004`, `NID-005`, `NID-006`) |
| Benign Traffic False Positives (`benign.pcap`) | **0** |
| Precision / Recall / F1 | **100.0% / 100.0% / 100.0%** |
| Streaming PCAP Throughput | **~2,000 pkt/s** (Scapy `PcapReader`, single pass) |
| Static Security & Lint Gates | **Ruff PASS**, **Bandit SAST 0 High/Medium**, **Pytest 9/9 PASS** |
