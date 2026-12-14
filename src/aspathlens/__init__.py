"""aspathlens - BGP route policy anomaly detector.

Zero dependency. Parses a route policy list, detects private ASNs in public
paths, prepend abuse, over-specific prefixes, missing max-prefix guards and
routes without ROV validation. Every finding carries the policy line and raw rule.
"""
from __future__ import annotations

import ipaddress as ip
import json
import re
from dataclasses import dataclass, field
from collections import Counter

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
ROUTE_RE = re.compile(r"^route\s+(\S+)\s+((?:\d+\s*)+?)\s+(permit|deny)\b(.*)$", re.I)
ASN_RE = re.compile(r"\d+")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("AP001", "private ASN in public path", "high", "private ASN leaked into an external AS-PATH"),
    Rule("AP002", "excessive AS prepend", "medium", "repeated prepends distort path selection"),
    Rule("AP003", "over-specific prefix", "high", "prefix longer than commonly accepted limits"),
    Rule("AP004", "no max-prefix guard", "medium", "peer can announce unbounded prefixes"),
    Rule("AP005", "route without ROV validation", "high", "origin validation is not recorded for this route"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    routes: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "routes": self.routes, "notes": self.notes, "errors": self.errors}


def audit_text(text: str, source: str = "policy") -> Report:
    report = Report()

    def add(rule_id: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, r.id, r.title, r.severity, r.why, evidence[:200]))

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ROUTE_RE.match(line)
        if not match:
            report.errors.append(f"line {lineno}: unparseable route")
            continue
        report.routes += 1
        prefix, aspath, _action, rest = match.groups()
        asns = [int(x) for x in ASN_RE.findall(aspath)]

        for asn in asns:
            if 64512 <= asn <= 65534 or 4200000000 <= asn <= 4294967294:
                add("AP001", lineno, f"asn={asn} | {line}")
                break
        counts = Counter(asns)
        if counts and max(counts.values()) > 6:
            asn, times = counts.most_common(1)[0]
            add("AP002", lineno, f"asn={asn} prepends={times} | {line}")
        try:
            network = ip.ip_network(prefix, strict=False)
            limit = 32 if network.version == 4 else 128
            if network.prefixlen >= (25 if network.version == 4 else 49):
                add("AP003", lineno, f"prefix={prefix} len={network.prefixlen}/{limit} | {line}")
        except ValueError as exc:
            report.errors.append(f"line {lineno}: {exc}")
        if not re.search(r"max-prefix\s*=\s*\d+", rest, re.I):
            add("AP004", lineno, line)
        if not re.search(r"\brov\s*=\s*(yes|valid|true)\b", rest, re.I):
            add("AP005", lineno, line)

    if not report.findings:
        report.notes.append("no route anomaly detected; absence of findings is not proof of path integrity")
    report.notes.append("policy text may not reflect live RIB; cross-check with route views before acting")
    return report


def audit_file(path: str) -> Report:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(f"{path}: {exc}")
        return report
    return audit_text(text, path.split("/")[-1].split("\\")[-1])


def render_text(report: Report) -> str:
    lines = ["aspathlens report",
             f"  routes      : {report.routes}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
