from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: str  # low | medium | high | critical
    mitre_tactic: str
    mitre_technique: str
    src_ip: str
    dst_ip: str
    timestamp: float
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    source: str
    packets_analyzed: int
    duration_seconds: float
    alerts: list[Alert] = field(default_factory=list)

    @property
    def packets_per_second(self) -> float:
        if self.duration_seconds <= 0:
            return float(self.packets_analyzed)
        return round(self.packets_analyzed / self.duration_seconds, 1)

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for alert in self.alerts:
            key = alert.severity.lower()
            if key in counts:
                counts[key] += 1
        return counts

    def mitre_summary(self) -> list[dict[str, Any]]:
        grouped: dict[tuple[str, str], int] = {}
        for alert in self.alerts:
            k = (alert.mitre_technique, alert.mitre_tactic)
            grouped[k] = grouped.get(k, 0) + 1
        return [
            {"technique": tech, "tactic": tactic, "count": count}
            for (tech, tactic), count in sorted(grouped.items())
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "packets_analyzed": self.packets_analyzed,
            "duration_seconds": round(self.duration_seconds, 4),
            "packets_per_second": self.packets_per_second,
            "total_alerts": len(self.alerts),
            "severity_counts": self.severity_counts(),
            "mitre_summary": self.mitre_summary(),
            "alerts": [a.to_dict() for a in self.alerts],
        }
