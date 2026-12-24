"""Command line entry point for nginxvet."""

from __future__ import annotations

import argparse
import glob
import os
import sys
from typing import List

from .parser import ParseError
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_text, sort_findings


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for pattern in ("*.conf", "**/*.conf", "sites-enabled/*", "conf.d/*.conf"):
                paths.extend(glob.glob(os.path.join(target, pattern), recursive=True))
            continue
        matched = glob.glob(target)
        paths.extend(matched if matched else [target])
    unique: List[str] = []
    for path in paths:
        if path not in unique and os.path.isfile(path):
            unique.append(path)
    return sorted(unique)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nginxvet",
        description=(
            "Static review of nginx configuration files: weak TLS settings, "
            "missing security headers, alias traversal, autoindex and more."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="nginx config files or directories to scan (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<26} {RULE_SEVERITY[rule]}")
        return 0

    paths = expand_targets(args.targets)
    if not paths:
        print("nginxvet: no nginx config files found", file=sys.stderr)
        return 2

    findings = []
    scanned = 0
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"nginxvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        try:
            file_findings = analyse_text(text)
        except ParseError as exc:
            print(f"nginxvet: {path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        for finding in file_findings:
            finding.context = (f"{path}: {finding.context}" if finding.context else path)
            findings.append(finding)

    if scanned == 0:
        print("nginxvet: no readable files", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, scanned))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
