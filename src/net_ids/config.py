from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

DEFAULT_RULES: dict[str, Any] = {
    "port_scan": {
        "syn_unique_ports_threshold": 12,
        "stealth_flags_threshold": 5,
        "window_seconds": 60.0,
    },
    "arp_spoof": {
        "enabled": True,
        "min_mac_changes": 1,
    },
    "dns_tunneling": {
        "min_entropy": 3.6,
        "min_label_length": 28,
        "min_suspicious_queries": 3,
    },
    "c2_beaconing": {
        "min_connections": 6,
        "min_interval_seconds": 2.0,
        "max_interval_seconds": 300.0,
        "max_jitter_cv": 0.15,
    },
    "cleartext_creds": {
        "enabled": True,
        "monitored_ports": [21, 23, 80, 110, 143, 8080],
    },
    "auth_bruteforce": {
        "target_ports": [22, 3389, 21, 23],
        "min_attempts": 10,
        "window_seconds": 60.0,
    },
}


def load_rules(path: str | Path | None = None) -> dict[str, Any]:
    rules = deepcopy(DEFAULT_RULES)
    if path is None:
        return rules
    loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    for section, values in loaded.items():
        if section in rules and isinstance(values, dict):
            rules[section].update(values)
        else:
            rules[section] = values
    return rules
