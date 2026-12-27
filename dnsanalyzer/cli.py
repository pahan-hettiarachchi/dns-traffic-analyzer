"""Command-line interface."""

import argparse
import json
import sys
from pathlib import Path

from scapy.error import Scapy_Exception

from .capture import read_queries
from .detectors import analyze


def load_allowlist(path):
    if not path:
        return frozenset()
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return frozenset(line.strip().lower() for line in lines
                     if line.strip() and not line.startswith("#"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dnsanalyzer",
        description="Find DNS tunneling and DGA domains in a packet capture.")
    parser.add_argument("pcap", help="pcap or pcapng file to analyze")
    parser.add_argument("--json", metavar="FILE", help="also write a JSON report")
    parser.add_argument("--allowlist", metavar="FILE",
                        help="trusted registered domains, one per line")
    parser.add_argument("--threshold", type=int, default=60,
                        help="minimum score to report, 0-100 (default: 60)")
    args = parser.parse_args(argv)

    try:
        queries = read_queries(args.pcap)
        findings = analyze(queries, load_allowlist(args.allowlist), args.threshold)
    except (OSError, Scapy_Exception) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"Analyzed {len(queries)} DNS queries, {len(findings)} finding(s)\n")
    for f in findings:
        print(f"[{f.score:>3}] {f.kind.upper():<10} {f.target}")
        print(f"      clients: {', '.join(f.clients)}  queries: {f.queries}")
        print(f"      why: {'; '.join(f.reasons)}")

    if args.json:
        report = {"queries": len(queries),
                  "findings": [f.to_dict() for f in findings]}
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nJSON report written to {args.json}")

    return 1 if findings else 0
