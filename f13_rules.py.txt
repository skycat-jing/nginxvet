"""Rules for nginxvet. Each rule inspects the parsed nginx configuration."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .parser import Directive, parse

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "ssl-protocols-weak": "high",
    "ssl-ciphers-weak": "high",
    "ssl-certificate-missing": "high",
    "alias-traversal": "high",
    "user-root": "high",
    "hsts-missing": "medium",
    "autoindex-on": "medium",
    "proxy-pass-http": "medium",
    "proxy-ssl-verify-off": "medium",
    "client-body-unlimited": "medium",
    "cors-wildcard": "medium",
    "if-in-location": "medium",
    "return-http-redirect": "medium",
    "csp-missing": "low",
    "server-tokens-on": "low",
    "access-log-off": "low",
    "error-log-off": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

WEAK_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}
WEAK_CIPHER = re.compile(r"(rc4|3des|des|export|null|md5|anon)", re.IGNORECASE)


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    context: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "context": self.context,
        }


@dataclass
class ServerInfo:
    ssl: bool = False
    has_certificate: bool = False
    headers: Set[str] = field(default_factory=set)


@dataclass
class Flags:
    server_tokens: Optional[str] = None
    server_tokens_line: int = 0
    server_tokens_context: str = "http"
    saw_server: bool = False


def _finding(rule: str, line: int, message: str, context: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        context=context,
    )


def _server_label(block: List[Directive], line: int) -> str:
    for directive in block:
        if directive.name == "server_name" and directive.args:
            return "server " + " ".join(directive.args)
    for directive in block:
        if directive.name == "listen" and directive.args:
            return "server listen " + " ".join(directive.args)
    return f"server at line {line}"


def _server_info(block: List[Directive]) -> ServerInfo:
    info = ServerInfo()
    for directive in block:
        if directive.name == "listen" and "ssl" in directive.args:
            info.ssl = True
        if directive.name == "ssl" and directive.args == ["on"]:
            info.ssl = True
        if directive.name == "ssl_certificate":
            info.has_certificate = True
        if directive.name == "add_header" and directive.args:
            info.headers.add(directive.args[0].lower())
    return info


def _check_ssl_directive(directive: Directive, context: str, out: List[Finding]) -> None:
    if directive.name == "ssl_protocols":
        weak = [p for p in directive.args if p.lower() in WEAK_PROTOCOLS]
        if weak:
            out.append(
                _finding(
                    "ssl-protocols-weak",
                    directive.line,
                    "weak TLS protocol enabled: " + ", ".join(weak),
                    context,
                )
            )
    elif directive.name == "ssl_ciphers":
        ciphers = " ".join(directive.args)
        if WEAK_CIPHER.search(ciphers):
            out.append(
                _finding(
                    "ssl-ciphers-weak",
                    directive.line,
                    "cipher list includes a weak suite (RC4, 3DES, NULL, EXPORT, MD5 or anonymous)",
                    context,
                )
            )


def _check_location(directive: Directive, context: str, out: List[Finding]) -> None:
    block = directive.block or []
    for child in block:
        if child.name == "autoindex" and child.args[:1] == ["on"]:
            out.append(_finding("autoindex-on", child.line, "directory listing is enabled", context))
        if child.name == "alias" and child.args:
            target = child.args[0]
            if "$" in target:
                out.append(
                    _finding(
                        "alias-traversal",
                        child.line,
                        "alias uses a variable; a crafted request path can escape the intended directory",
                        context,
                    )
                )
            elif directive.args and directive.args[0].endswith("/") and not target.endswith("/"):
                out.append(
                    _finding(
                        "alias-traversal",
                        child.line,
                        "alias for a trailing-slash location does not end with /; path traversal is possible",
                        context,
                    )
                )
        if child.name == "if":
            out.append(
                _finding(
                    "if-in-location",
                    child.line,
                    "if inside location is evaluated per request and has surprising semantics; use a separate location or map",
                    context,
                )
            )
        if child.name == "proxy_pass" and child.args:
            target = child.args[0].lower()
            if target.startswith("http://"):
                out.append(
                    _finding(
                        "proxy-pass-http",
                        child.line,
                        "proxy_pass goes to an upstream over plain HTTP",
                        context,
                    )
                )
        if child.name == "proxy_ssl_verify" and child.args[:1] == ["off"]:
            out.append(
                _finding(
                    "proxy-ssl-verify-off",
                    child.line,
                    "certificate verification of the upstream is disabled",
                    context,
                )
            )
        if child.name == "client_max_body_size" and child.args[:1] == ["0"]:
            out.append(
                _finding(
                    "client-body-unlimited",
                    child.line,
                    "client_max_body_size 0 removes the request body limit",
                    context,
                )
            )
        if child.name == "add_header" and child.args:
            if child.args[0].lower() == "access-control-allow-origin" and child.args[1:2] == ["*"]:
                out.append(
                    _finding(
                        "cors-wildcard",
                        child.line,
                        "Access-Control-Allow-Origin is *; any site can read the response",
                        context,
                    )
                )
        if child.name == "return" and len(child.args) >= 2:
            if child.args[0].isdigit() and child.args[1].lower().startswith("http://"):
                out.append(
                    _finding(
                        "return-http-redirect",
                        child.line,
                        "redirect points at plain http:// instead of https://",
                        context,
                    )
                )
        if child.block is not None and child.name == "location":
            nested = " ".join(child.args) if child.args else "nested"
            _check_location(child, f"{context} > location {nested}", out)


def _check_block(directives: List[Directive], context: str, server: Optional[ServerInfo], flags: Flags, out: List[Finding]) -> None:
    for directive in directives:
        name = directive.name
        if name == "server_tokens" and directive.args:
            flags.server_tokens = directive.args[0]
            flags.server_tokens_line = directive.line
            flags.server_tokens_context = context
        if name == "user" and directive.args and directive.args[0] in ("root", "sudo"):
            out.append(_finding("user-root", directive.line, "worker processes run as root", context))
        if name == "access_log" and directive.args == ["off"]:
            out.append(_finding("access-log-off", directive.line, "access logging is disabled", context))
        if name == "error_log" and directive.args == ["off"]:
            out.append(
                _finding(
                    "error-log-off",
                    directive.line,
                    "error_log off writes to a file named 'off' instead of disabling logging; use error_log /dev/null crit",
                    context,
                )
            )
        _check_ssl_directive(directive, context, out)

        if name == "location":
            label = " ".join(directive.args) if directive.args else "nested"
            _check_location(directive, f"{context} > location {label}", out)
            continue

        if name == "server" and directive.block is not None:
            flags.saw_server = True
            label = _server_label(directive.block, directive.line)
            info = _server_info(directive.block)
            server_context = f"{context} > {label}" if context != "http" else label
            if info.ssl and not info.has_certificate:
                out.append(
                    _finding(
                        "ssl-certificate-missing",
                        directive.line,
                        "server listens with ssl but has no ssl_certificate",
                        server_context,
                    )
                )
            if info.ssl and "strict-transport-security" not in info.headers:
                out.append(
                    _finding(
                        "hsts-missing",
                        directive.line,
                        "HTTPS server has no Strict-Transport-Security header",
                        server_context,
                    )
                )
            if info.ssl and "content-security-policy" not in info.headers:
                out.append(
                    _finding(
                        "csp-missing",
                        directive.line,
                        "HTTPS server has no Content-Security-Policy header",
                        server_context,
                    )
                )
            _check_block(directive.block, server_context, info, flags, out)
            continue

        if directive.block is not None:
            _check_block(directive.block, context, server, flags, out)


def analyse_text(text: str) -> List[Finding]:
    directives = parse(text)
    out: List[Finding] = []
    flags = Flags()
    _check_block(directives, "http", None, flags, out)

    if flags.saw_server and flags.server_tokens == "on":
        out.append(
            _finding(
                "server-tokens-on",
                flags.server_tokens_line,
                "server_tokens is on; the nginx version is sent in every response",
                flags.server_tokens_context,
            )
        )
    return sort_findings(out)


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.line, f.rule))
