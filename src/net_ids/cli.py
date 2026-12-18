from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from net_ids.config import load_rules
from net_ids.engine import DetectionEngine
from net_ids.pcap_gen import generate_sample_pcaps
from net_ids.reporters import format_cef, format_json, format_markdown, format_text

EXPECTED_ATTACK_RULES = {
    "NID-001",
    "NID-001B",
    "NID-002",
    "NID-003",
    "NID-004",
    "NID-005",
    "NID-006",
}


def cmd_analyze(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    engine = DetectionEngine(rules)
    result = engine.analyze_pcap(args.pcap)

    formatters = {
        "text": format_text,
        "json": format_json,
        "cef": format_cef,
        "markdown": format_markdown,
    }
    output = formatters[args.format](result)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output + "\n", encoding="utf-8")
        print(f"[net-ids] Report written to {out_path} ({len(result.alerts)} alerts)")
    else:
        print(output)

    if args.fail_on_alert and result.alerts:
        return 2
    return 0


def cmd_generate_samples(args: argparse.Namespace) -> int:
    paths = generate_sample_pcaps(args.out_dir)
    for name, path in paths.items():
        print(f"[net-ids] Generated {name:8}: {path}")
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    engine = DetectionEngine(rules)
    with tempfile.TemporaryDirectory() as tmp:
        paths = generate_sample_pcaps(tmp)
        benign_res = engine.analyze_pcap(paths["benign"])
        mixed_res = engine.analyze_pcap(paths["mixed"])

    detected_rules = {a.rule_id for a in mixed_res.alerts}
    tp = len(EXPECTED_ATTACK_RULES & detected_rules)
    fn = len(EXPECTED_ATTACK_RULES - detected_rules)
    fp = len(benign_res.alerts)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    print("=== Net-IDS Detection Benchmark ===")
    print(f"Benign PCAP packets   : {benign_res.packets_analyzed}")
    print(f"Benign False Positives: {fp}")
    print(f"Mixed PCAP packets    : {mixed_res.packets_analyzed}")
    print(f"Mixed Throughput      : {mixed_res.packets_per_second} pkt/s")
    print(f"Rules Matched         : {tp}/{len(EXPECTED_ATTACK_RULES)} ({sorted(detected_rules)})")
    print(f"Precision             : {precision * 100:.1f}%")
    print(f"Recall                : {recall * 100:.1f}%")
    print(f"F1 Score              : {f1 * 100:.1f}%")

    return 0 if (recall == 1.0 and fp == 0) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="net-ids",
        description="Network Intrusion Detection & PCAP Threat Hunting Engine (MITRE ATT&CK)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze a PCAP file for threats.")
    p_analyze.add_argument("pcap", help="Path to input .pcap or .pcapng file.")
    p_analyze.add_argument("--rules", default=None, help="Optional YAML rules override file.")
    p_analyze.add_argument(
        "--format",
        choices=["text", "json", "cef", "markdown"],
        default="text",
        help="Output report format.",
    )
    p_analyze.add_argument("--out", default=None, help="Optional output file path.")
    p_analyze.add_argument(
        "--fail-on-alert",
        action="store_true",
        help="Exit with code 2 if one or more alerts are raised.",
    )
    p_analyze.set_defaults(func=cmd_analyze)

    p_gen = sub.add_parser("generate-samples", help="Generate synthetic benign/attack PCAPs.")
    p_gen.add_argument("--out-dir", default="samples", help="Directory for generated PCAP files.")
    p_gen.set_defaults(func=cmd_generate_samples)

    p_bench = sub.add_parser(
        "benchmark", help="Run automated precision/recall/false-positive benchmark."
    )
    p_bench.add_argument("--rules", default=None, help="Optional YAML rules override file.")
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
