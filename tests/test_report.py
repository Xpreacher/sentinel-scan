import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel_scan.cli import _report_findings, _report_services
from sentinel_scan.scanner import Observation


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.observation = Observation(
            host="192.0.2.10",
            port=22,
            service="SSH",
            product="openssh",
            vendor="openbsd",
            version="9.2p1",
            cpe_name="cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*",
            banner="SSH-2.0-OpenSSH_9.2p1",
        )

    def test_findings_include_host_evidence_severity_and_remediation(self):
        cve_record = {
            "id": "CVE-2024-0001",
            "descriptions": [{"lang": "en", "value": "Example issue"}],
            "metrics": {"cvssMetricV31": [{
                "cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}
            }]},
            "references": [{"url": "https://vendor.example/advisory"}],
            "configurations": [{"nodes": [{"cpeMatch": [{
                "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                "vulnerable": True,
                "versionStartIncluding": "9.0",
                "versionEndExcluding": "9.3",
            }]}]}],
        }
        with patch(
            "sentinel_scan.cli.get_cves", return_value=([cve_record], None)
        ):
            findings, warnings = _report_findings(
                [self.observation], ":memory:", offline=True
            )
        self.assertEqual(warnings, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["host"], "192.0.2.10")
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertIn("possible", findings[0]["confidence"])
        self.assertIn("Upgrade", findings[0]["remediation"])

    def test_renders_html_report(self) -> None:
        from sentinel_scan.html_report import render_html_report
        html_text = render_html_report({
            "scope": {"target": "127.0.0.1", "tcp_ports": [80]},
            "generated_at": "2026-01-01T00:00:00Z",
            "open_services": [{"host": "127.0.0.1", "port": 80, "service": "HTTP", "product": "http_server", "version": "2.4.49", "exploitdb_references": []}],
            "findings": [{"severity": "CRITICAL", "cve_id": "CVE-2021-41773", "host": "127.0.0.1", "port": 80, "product": "http_server", "version": "2.4.49", "description": "Test finding"}],
            "warnings": [],
        })
        self.assertIn("SentinelScan Security Report", html_text)
        self.assertIn("CVE-2021-41773", html_text)

    def test_services_include_exploitdb_references(self):
        reference = {
            "exploit_id": "1001",
            "title": "OpenSSH 9.2p1 - Example",
            "url": "https://www.exploit-db.com/exploits/1001",
            "match_basis": "textual",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            database = str(Path(temp_dir) / "cache.sqlite3")
            with patch(
                "sentinel_scan.cli.get_exploitdb_matches",
                return_value=([reference], None),
            ):
                services, warnings = _report_services(
                    [self.observation], database, offline=True
                )
        self.assertEqual(warnings, [])
        self.assertEqual(services[0]["exploitdb_references"], [reference])
        self.assertEqual(services[0]["banner"], "SSH-2.0-OpenSSH_9.2p1")


if __name__ == "__main__":
    unittest.main()

