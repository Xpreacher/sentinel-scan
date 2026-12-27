"""HTML report generator."""

from __future__ import annotations

import html
from typing import Any


def render_html_report(report: dict[str, Any]) -> str:
    scope = report.get("scope", {})
    services = report.get("open_services", [])
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings = sorted(
        report.get("findings", []),
        key=lambda item: severity_rank.get((item.get("severity") or "").upper(), 4),
    )
    warnings = report.get("warnings", [])

    service_rows = ""
    for svc in services:
        edb_links = "<br>".join(
            f'<a href="{html.escape(ref.get("url", ""))}" target="_blank">'
            f'EDB-{html.escape(str(ref.get("exploit_id", "")))}: {html.escape(ref.get("title", ""))}</a>'
            for ref in svc.get("exploitdb_references", [])
        ) or "None"
        service_rows += (
            f"<tr>"
            f"<td>{html.escape(str(svc.get('host', '')))}</td>"
            f"<td>{html.escape(str(svc.get('port', '')))}</td>"
            f"<td>{html.escape(str(svc.get('service') or '-'))}</td>"
            f"<td>{html.escape(str(svc.get('product') or '-'))} {html.escape(str(svc.get('version') or ''))}</td>"
            f"<td>{html.escape(str(svc.get('os_guess') or '-'))}"
            + (f"<br><small>TLS: {html.escape(str(svc['tls_info'].get('status')))} ({html.escape(str(svc['tls_info'].get('days_remaining')))}d)</small>" if svc.get('tls_info') else "")
            + "</td>"
            f"<td>{edb_links}</td>"
            f"</tr>"
        )
    if not service_rows:
        service_rows = '<tr><td colspan="6">No open services detected.</td></tr>'

    finding_rows = ""
    for f in findings:
        sev = (f.get("severity") or "UNKNOWN").upper()
        badge_class = sev.lower() if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "unknown"
        finding_rows += (
            f"<tr>"
            f"<td><span class='badge {badge_class}'>{html.escape(sev)}</span></td>"
            f"<td><strong>{html.escape(str(f.get('cve_id', '')))}</strong></td>"
            f"<td>{html.escape(str(f.get('host', '')))}:{html.escape(str(f.get('port', '')))}</td>"
            f"<td>{html.escape(str(f.get('product', '')))} {html.escape(str(f.get('version', '')))}</td>"
            f"<td>{html.escape(str(f.get('description') or f.get('remediation') or 'Review vendor advisory'))}</td>"
            f"</tr>"
        )
    if not finding_rows:
        finding_rows = '<tr><td colspan="5">No possible CVE findings matched.</td></tr>'

    warning_html = ""
    if warnings:
        items = "".join(f"<li>{html.escape(w)}</li>" for w in warnings)
        warning_html = f"<div class='warnings'><h3>Warnings</h3><ul>{items}</ul></div>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SentinelScan Report - {html.escape(str(scope.get('target', '')))}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
  .container {{ max-width: 1100px; margin: auto; }}
  h1, h2 {{ color: #38bdf8; }}
  .cards {{ display: flex; gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: #1e293b; padding: 1rem 1.5rem; border-radius: 8px; flex: 1; border: 1px solid #334155; }}
  .card h3 {{ margin: 0; font-size: 0.9rem; color: #94a3b8; }}
  .card p {{ margin: 0.5rem 0 0; font-size: 1.8rem; font-weight: bold; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; margin-bottom: 2rem; }}
  th, td {{ padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; }}
  th {{ background: #020617; color: #38bdf8; }}
  a {{ color: #38bdf8; }}
  .badge {{ padding: 0.25rem 0.6rem; border-radius: 4px; font-weight: bold; font-size: 0.8rem; color: #fff; }}
  .critical {{ background: #dc2626; }}
  .high {{ background: #ea580c; }}
  .medium {{ background: #ca8a04; }}
  .low {{ background: #2563eb; }}
  .unknown {{ background: #475569; }}
  .warnings {{ background: #451a03; border: 1px solid #d97706; padding: 1rem; border-radius: 8px; margin-bottom: 1.5rem; }}
</style>
</head>
<body>
<div class="container">
  <h1>SentinelScan Security Report</h1>
  <p>Target: <strong>{html.escape(str(scope.get('target', '')))}</strong> | Generated: {html.escape(str(report.get('generated_at', '')))}</p>
  <div class="cards">
    <div class="card"><h3>Open Services</h3><p>{len(services)}</p></div>
    <div class="card"><h3>Possible CVEs</h3><p>{len(findings)}</p></div>
    <div class="card"><h3>Ports Checked</h3><p>{len(scope.get('tcp_ports', []))}</p></div>
    <div class="card"><h3>Duration</h3><p>{html.escape(str(report.get('duration_seconds', '-')))}s</p></div>
  </div>
  {warning_html}
  <h2>Open Services</h2>
  <table>
    <thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Product / Version</th><th>OS Guess</th><th>Exploit-DB References</th></tr></thead>
    <tbody>{service_rows}</tbody>
  </table>
  <h2>Possible CVE Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>CVE ID</th><th>Target</th><th>Product</th><th>Details</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</div>
</body>
</html>
"""
