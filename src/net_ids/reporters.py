from __future__ import annotations

import json

from net_ids.models import Alert, ScanResult

CEF_SEVERITY_MAP = {
    "low": 3,
    "medium": 5,
    "high": 8,
    "critical": 10,
}


def _cef_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=")


def alert_to_cef(alert: Alert) -> str:
    sev = CEF_SEVERITY_MAP.get(alert.severity.lower(), 5)
    ext = (
        f"src={alert.src_ip} dst={alert.dst_ip} "
        f"cs1Label=MITRETechnique cs1={alert.mitre_technique} "
        f"cs2Label=MITRETactic cs2={_cef_escape(alert.mitre_tactic)} "
        f"msg={_cef_escape(alert.summary)}"
    )
    return (
        f"CEF:0|NetIDS|NetworkIDS|1.0|{_cef_escape(alert.rule_id)}|"
        f"{_cef_escape(alert.title)}|{sev}|{ext}"
    )


def format_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def format_cef(result: ScanResult) -> str:
    return "\n".join(alert_to_cef(a) for a in result.alerts)


def format_markdown(result: ScanResult) -> str:
    sev = result.severity_counts()
    lines = [
        "# Net-IDS Incident & Threat Hunting Report",
        "",
        f"- **Source:** `{result.source}`",
        f"- **Packets Analyzed:** `{result.packets_analyzed}`",
        f"- **Analysis Time:** `{result.duration_seconds:.4f}s` "
        f"(`{result.packets_per_second}` pkt/s)",
        f"- **Total Alerts:** `{len(result.alerts)}` "
        f"(Critical: `{sev['critical']}`, High: `{sev['high']}`, "
        f"Medium: `{sev['medium']}`, Low: `{sev['low']}`)",
        "",
    ]
    if not result.alerts:
        lines.append("No malicious or anomalous patterns detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "## MITRE ATT&CK Coverage",
            "",
            "| Technique | Tactic | Alerts |",
            "|---|---|---|",
        ]
    )
    for row in result.mitre_summary():
        lines.append(f"| `{row['technique']}` | {row['tactic']} | {row['count']} |")

    lines.extend(
        [
            "",
            "## Alerts",
            "",
            "| Rule | Severity | MITRE | Title | Source -> Destination | Summary |",
            "|---|---|---|---|---|---|",
        ]
    )
    for a in result.alerts:
        lines.append(
            f"| `{a.rule_id}` | **{a.severity.upper()}** | `{a.mitre_technique}` | "
            f"{a.title} | `{a.src_ip}` -> `{a.dst_ip}` | {a.summary} |"
        )
    return "\n".join(lines)


def format_text(result: ScanResult) -> str:
    sev = result.severity_counts()
    header = (
        f"[net-ids] source={result.source} packets={result.packets_analyzed} "
        f"elapsed={result.duration_seconds:.3f}s ({result.packets_per_second} pkt/s) "
        f"alerts={len(result.alerts)} "
        f"(C={sev['critical']} H={sev['high']} M={sev['medium']} L={sev['low']})"
    )
    if not result.alerts:
        return f"{header}\n  No alerts triggered."
    body = [
        f"  [{a.severity.upper():8}] {a.rule_id:8} ({a.mitre_technique:9}) "
        f"{a.src_ip} -> {a.dst_ip} | {a.summary}"
        for a in result.alerts
    ]
    return "\n".join([header, *body])
