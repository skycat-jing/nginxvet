"""Text and JSON rendering for nginxvet."""

from __future__ import annotations

import json
from typing import Dict, List

from .rules import Finding

SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def count_by_severity(findings: List[Finding]) -> Dict[str, int]:
    return {
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }


def render_text(findings: List[Finding], files_scanned: int) -> str:
    if not findings:
        return f"nginxvet: no findings in {files_scanned} file(s)"
    lines: List[str] = []
    for finding in findings:
        tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
        lines.append(f"{tag:<4} line {finding.line:<4} {finding.rule}")
        lines.append(f"       {finding.message}")
        if finding.context:
            lines.append(f"       in: {finding.context}")
    counts = count_by_severity(findings)
    lines.append("")
    lines.append(
        f"summary: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low in {files_scanned} file(s)"
    )
    return "\n".join(lines)


def render_json(findings: List[Finding], files_scanned: int) -> str:
    return json.dumps(
        {
            "files_scanned": files_scanned,
            "summary": count_by_severity(findings),
            "findings": [f.as_dict() for f in findings],
        },
        indent=2,
    )
