"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .exploitdb import get_exploitdb_matches
from .html_report import render_html_report
from .nmap_import import parse_nmap_xml
from .scanner import DEFAULT_PORTS, MAX_PORTS, MAX_TARGETS, discover_live_hosts, parse_ports, resolve_targets, scan
from .vulnerabilities import find_vulnerabilities, get_cves


def _default_database() -> str:
    return str(Path.home() / ".cache" / "sentinel-scan" / "vulnerabilities.sqlite3")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-scan",
        description="Authorized, non-invasive TCP service and vulnerability scanner.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  sentinel-scan scan --target 127.0.0.1 --i-have-authorization --output report.json\n"
            "  sentinel-scan scan --target 192.0.2.0/24 --ports 22,80,443 --i-have-authorization --html-output report.html\n\n"
            "Run 'sentinel-scan scan --help' for all scan options.\n"
            "Only scan systems you own or are explicitly authorized to assess. "
            "This tool does not execute exploits."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="scan an authorized target")
    scan_parser.add_argument("--target", help="one host/IP or CIDR range (max 256 addresses)")
    scan_parser.add_argument("--nmap-xml", help="import an authorized Nmap XML (-oX) file instead of active scanning")
    scan_parser.add_argument(
        "--ports",
        default=",".join(map(str, DEFAULT_PORTS)),
        help="TCP ports and ranges, e.g. 22,80,443,8000-8010 (max 1024 ports)",
    )
    scan_parser.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="confirm that you are authorized to scan this target (required)",
    )
    scan_parser.add_argument("--timeout", type=float, default=1.0, help="per-port connect timeout (0.1-10 sec)")
    scan_parser.add_argument("--workers", type=int, default=16, help="parallel probes (1-64)")
    scan_parser.add_argument(
        "--discover-hosts",
        action="store_true",
        help="probe subnet targets first and only port-scan live hosts",
    )
    scan_parser.add_argument(
        "--allow-full-ports",
        action="store_true",
        help="allow scanning more than 1024 ports (up to all 65535 TCP ports)",
    )
    scan_parser.add_argument("--database", default=_default_database(), help="local SQLite CVE cache")
    scan_parser.add_argument("--offline", action="store_true", help="use cached CVE data only")
    scan_parser.add_argument("--output", help="write the JSON report to this file")
    scan_parser.add_argument("--html-output", help="write an easy-to-read HTML report to this file")
    scan_parser.add_argument(
        "--min-severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        type=str.upper,
        help="only report findings at or above this severity (LOW, MEDIUM, HIGH, CRITICAL)",
    )
    return parser


def _report_findings(observations: list[Any], database: str,
                     offline: bool) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []
    queried: dict[str, tuple[list[dict[str, Any]], str | None]] = {}
    for observation in observations:
        if not (observation.cpe_name and observation.vendor and observation.product
                and observation.version):
            continue
        if observation.cpe_name not in queried:
            queried[observation.cpe_name] = get_cves(
                observation.cpe_name, database, offline=offline
            )
        cves, warning = queried[observation.cpe_name]
        if warning:
            warnings.append(f"{observation.cpe_name}: {warning}")
        findings.extend(
            {
                "host": observation.host,
                "port": observation.port,
                "service": observation.service,
                "product": observation.product,
                "version": observation.version,
                **finding,
            }
            for finding in find_vulnerabilities(
                cves, observation.vendor, observation.product, observation.version
            )
        )
    return findings, sorted(set(warnings))


def _report_services(observations: list[Any], database: str, offline: bool
                     ) -> tuple[list[dict[str, Any]], list[str]]:
    services: list[dict[str, Any]] = []
    warnings: list[str] = []
    queried: dict[tuple[str, str], tuple[list[dict[str, Any]], str | None]] = {}
    for observation in observations:
        service = observation.to_dict()
        if observation.product and observation.version:
            key = (observation.product, observation.version)
            if key not in queried:
                queried[key] = get_exploitdb_matches(
                    database, observation.product, observation.version, offline=offline
                )
            references, warning = queried[key]
            service["exploitdb_references"] = references
            if warning:
                warnings.append(f"{observation.product} {observation.version}: {warning}")
        else:
            service["exploitdb_references"] = []
        services.append(service)
    return services, sorted(set(warnings))


def run_scan(args: argparse.Namespace) -> int:
    if not args.i_have_authorization:
        print(
            "Refusing to scan: pass --i-have-authorization only if you are "
            "authorized to assess this target.",
            file=sys.stderr,
        )
        return 2
    started = time.perf_counter()
    if getattr(args, "nmap_xml", None):
        hosts, ports, observations = parse_nmap_xml(args.nmap_xml)
        target_label = f"nmap-xml:{args.nmap_xml}"
    else:
        if not args.target:
            raise ValueError("Either --target or --nmap-xml must be provided.")
        port_limit = 65535 if getattr(args, "allow_full_ports", False) else MAX_PORTS
        ports = parse_ports(args.ports, max_ports=port_limit)
        hosts = resolve_targets(args.target)
        if len(hosts) > MAX_TARGETS:
            raise ValueError(f"Target resolved to more than {MAX_TARGETS} addresses.")
        if getattr(args, "discover_hosts", False) and len(hosts) > 1:
            hosts = discover_live_hosts(hosts, ports=ports, timeout=args.timeout, workers=args.workers)
        observations = scan(hosts, ports, args.timeout, args.workers)
        target_label = args.target
    findings, warnings = _report_findings(observations, args.database, args.offline)
    severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    if getattr(args, "min_severity", None):
        min_rank = severity_rank[args.min_severity]
        findings = [
            f for f in findings
            if severity_rank.get((f.get("severity") or "").upper(), 0) >= min_rank
        ]
    findings.sort(
        key=lambda f: severity_rank.get((f.get("severity") or "").upper(), 0),
        reverse=True,
    )
    services, exploitdb_warnings = _report_services(
        observations, args.database, args.offline
    )
    warnings = sorted(set(warnings + exploitdb_warnings))
    report = {
        "tool": "sentinel-scan",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.perf_counter() - started, 2),
        "authorization_confirmed": True,
        "scope": {"target": target_label, "resolved_addresses": list(hosts), "tcp_ports": list(ports)},
        "limitations": [
            "Only TCP connect scans and limited banner-based fingerprints are performed.",
            "Banner/version data may be incomplete or inaccurate.",
            "A CVE version match is a possible finding, not confirmation of vulnerability or exploitability.",
            "Exploit-DB catalog matches are textual references, not proof of applicability.",
            "Operating-system, configuration, and compensating-control prerequisites are not assessed.",
            "No exploit or intrusive vulnerability check is run.",
        ],
        "data_sources": {
            "cve_database": "NVD CVE API",
            "exploit_references": "Exploit-DB public CSV catalog",
        },
        "open_services": services,
        "findings": findings,
        "warnings": warnings,
    }
    encoded = json.dumps(report, indent=2)
    if args.output:
        output_path = os.path.abspath(args.output)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as report_file:
            report_file.write(encoded + "\n")
        print(f"JSON report written to {output_path}")
    if args.html_output:
        html_path = os.path.abspath(args.html_output)
        os.makedirs(os.path.dirname(html_path), exist_ok=True)
        with open(html_path, "w", encoding="utf-8") as html_file:
            html_file.write(render_html_report(report))
        print(f"HTML report written to {html_path}")
    print(
        f"Scanned {len(hosts)} address(es), {len(ports)} TCP port(s) in {report['duration_seconds']}s: "
        f"{len(observations)} open service(s), {len(findings)} possible CVE finding(s), "
        f"{sum(len(service['exploitdb_references']) for service in services)} "
        "Exploit-DB reference(s)."
    )
    for observation, service in zip(observations, services):
        label = " ".join(
            item for item in (
                observation.product,
                observation.version,
                f"({observation.service})" if observation.service else None,
            ) if item
        )
        os_tag = f" [OS guess: {observation.os_guess}]" if getattr(observation, "os_guess", None) else ""
        tls = getattr(observation, "tls_info", None)
        if tls:
            os_tag += f" [TLS: {tls.get('status')} ({tls.get('protocol')}, expires in {tls.get('days_remaining')}d)]"
        print(f"  {observation.host}:{observation.port} {label}{os_tag}".rstrip())
        for reference in service["exploitdb_references"]:
            print(
                f"    EXPLOIT-DB REFERENCE {reference['exploit_id']}: "
                f"{reference['title']} ({reference['url']})"
            )
    for finding in findings:
        print(
            f"  POSSIBLE {finding['cve_id']} at "
            f"{finding['host']}:{finding['port']} - {finding['severity'] or 'severity unavailable'}"
        )
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    return 0


def main() -> int:
    parser = _parser()
    args = parser.parse_args()
    try:
        if args.command == "scan":
            return run_scan(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())


