import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel_scan.vulnerabilities import (
    compare_versions,
    find_vulnerabilities,
    get_cves,
)


def cve(criteria, **boundaries):
    match = {
        "criteria": criteria,
        "vulnerable": True,
        **boundaries,
    }
    return {
        "id": "CVE-2024-0001",
        "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}
            }]
        },
        "references": [{"url": "https://example.test/advisory"}],
        "configurations": [{"nodes": [{"cpeMatch": [match]}]}],
    }


class VersionTests(unittest.TestCase):
    def test_compares_numeric_and_patch_versions(self):
        self.assertLess(compare_versions("1.9", "1.10"), 0)
        self.assertEqual(compare_versions("9.2p1", "9.2p1"), 0)
        self.assertGreater(compare_versions("2.0", "1.99"), 0)


class VulnerabilityMatchingTests(unittest.TestCase):
    def test_matches_inclusive_affected_range_and_keeps_confidence_possible(self):
        record = cve(
            "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            versionStartIncluding="9.0",
            versionEndExcluding="9.3",
        )
        result = find_vulnerabilities([record], "openbsd", "openssh", "9.2p1")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["confidence"], "possible")
        self.assertEqual(result[0]["severity"], "HIGH")
        self.assertIn("Upgrade", result[0]["remediation"])

    def test_rejects_versions_outside_range_and_unbounded_wildcards(self):
        bounded = cve(
            "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            versionEndExcluding="9.0",
        )
        wildcard = cve("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*")
        self.assertEqual(find_vulnerabilities([bounded], "openbsd", "openssh", "9.2"), [])
        self.assertEqual(find_vulnerabilities([wildcard], "openbsd", "openssh", "9.2"), [])

    def test_ignores_different_product(self):
        record = cve("cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*")
        self.assertEqual(find_vulnerabilities([record], "apache", "http_server", "2.4.51"), [])

    def test_nvd_results_are_cached_and_reused(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database = str(Path(temp_dir) / "cache.sqlite3")
            records = [cve("cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*")]
            with patch("sentinel_scan.vulnerabilities._fetch_nvd", return_value=records) as fetch:
                first, warning = get_cves(
                    "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*", database
                )
                second, cached_warning = get_cves(
                    "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*", database
                )
            self.assertEqual(first, records)
            self.assertEqual(second, records)
            self.assertIsNone(warning)
            self.assertIsNone(cached_warning)
            fetch.assert_called_once()


if __name__ == "__main__":
    unittest.main()


