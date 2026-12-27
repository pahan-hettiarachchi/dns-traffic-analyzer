"""Heuristic detectors for DGA domains and DNS tunneling."""

from collections import defaultdict
from dataclasses import asdict, dataclass

from .features import bigram_score, digit_ratio, entropy, split_domain, vowel_ratio

IGNORED_SUFFIXES = (".arpa", ".local", ".lan", ".internal")


@dataclass
class Finding:
    kind: str  # "dga", "dga-burst" or "tunneling"
    target: str
    score: int  # 0-100
    reasons: list
    clients: list
    queries: int

    def to_dict(self):
        return asdict(self)


def _relevant(queries, allowlist):
    for q in queries:
        if "." not in q.name or q.name.endswith(IGNORED_SUFFIXES):
            continue
        sub, base = split_domain(q.name)
        if base not in allowlist:
            yield q, sub, base


def score_domain(label):
    """Score how machine-generated a registered label looks (0-100, reasons)."""
    if len(label) < 8 or label.startswith("xn--"):
        return 0, []
    score, reasons = 0, []
    bigram = bigram_score(label)
    if bigram < -4.6:
        score += 45
        reasons.append(f"unnatural letter pairs ({bigram:.2f})")
    if entropy(label) > 3.3:
        score += 20
        reasons.append(f"high entropy ({entropy(label):.2f})")
    if vowel_ratio(label) < 0.25:
        score += 20
        reasons.append(f"few vowels ({vowel_ratio(label):.0%})")
    if 0.15 < digit_ratio(label) < 0.9:
        score += 15
        reasons.append("letters mixed with digits")
    if len(label) >= 15:
        score += 10
        reasons.append(f"long label ({len(label)} chars)")
    return min(score, 100), reasons


def detect_dga(queries, allowlist=frozenset(), threshold=60):
    domains = defaultdict(list)
    for q, _, base in _relevant(queries, allowlist):
        domains[base].append(q)

    findings, nx_by_client = [], defaultdict(set)
    for base, qs in domains.items():
        score, reasons = score_domain(base.split(".")[0])
        if any(q.nxdomain for q in qs):
            if score >= 45:
                score = min(score + 20, 100)
                reasons.append("domain does not exist (NXDOMAIN)")
            for q in qs:
                if q.nxdomain:
                    nx_by_client[q.client].add(base)
        if score >= threshold:
            findings.append(Finding("dga", base, score, reasons,
                                    sorted({q.client for q in qs}), len(qs)))

    # Many different failed lookups from one host is a classic DGA pattern.
    for client, failed in nx_by_client.items():
        if len(failed) >= 10:
            findings.append(Finding(
                "dga-burst", client, min(60 + len(failed), 100),
                [f"{len(failed)} different non-existent domains requested"],
                [client], len(failed)))
    return findings


def detect_tunneling(queries, allowlist=frozenset(), threshold=60):
    groups = defaultdict(list)
    for q, sub, base in _relevant(queries, allowlist):
        groups[base].append((q, sub))

    findings = []
    for base, items in groups.items():
        subs = {sub for _, sub in items if sub}
        if len(items) < 10 or not subs:
            continue
        score, reasons = 0, []
        joined = [s.replace(".", "") for s in subs]
        avg_len = sum(map(len, joined)) / len(joined)
        avg_entropy = sum(map(entropy, joined)) / len(joined)
        unique_ratio = len(subs) / len(items)
        odd_types = sum(q.qtype in ("TXT", "NULL") for q, _ in items) / len(items)

        if avg_len > 30:
            score += 35
            reasons.append(f"long subdomains (avg {avg_len:.0f} chars)")
        if avg_entropy > 3.5:
            score += 25
            reasons.append(f"high subdomain entropy (avg {avg_entropy:.2f})")
        if len(subs) >= 20 and unique_ratio > 0.8:
            score += 25
            reasons.append(f"{len(subs)} unique subdomains ({unique_ratio:.0%})")
        if odd_types > 0.3:
            score += 15
            reasons.append(f"{odd_types:.0%} TXT/NULL queries")

        if score >= threshold:
            findings.append(Finding("tunneling", base, min(score, 100), reasons,
                                    sorted({q.client for q, _ in items}), len(items)))
    return findings


def analyze(queries, allowlist=frozenset(), threshold=60):
    findings = (detect_tunneling(queries, allowlist, threshold)
                + detect_dga(queries, allowlist, threshold))
    return sorted(findings, key=lambda f: (-f.score, f.kind, f.target))
