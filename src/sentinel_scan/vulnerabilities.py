"""NVD CVE cache and conservative software-version range matching."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from contextlib import closing
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_MAX_AGE = 7 * 24 * 60 * 60


def _connect(path: str) -> sqlite3.Connection:
    if path != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute(
        """CREATE TABLE IF NOT EXISTS cve_cache (
               cpe_name TEXT NOT NULL,
               cve_id TEXT NOT NULL,
               fetched_at INTEGER NOT NULL,
               payload TEXT NOT NULL,
               PRIMARY KEY (cpe_name, cve_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS cache_queries (
               cpe_name TEXT PRIMARY KEY,
               fetched_at INTEGER NOT NULL
           )"""
    )
    return connection


def _fetch_nvd(cpe_name: str, api_key: str | None) -> list[dict[str, Any]]:
    headers = {"User-Agent": "sentinel-scan/0.1.0"}
    if api_key:
        headers["apiKey"] = api_key
    records: list[dict[str, Any]] = []
    start_index = 0
    while True:
        params = urlencode({
            "cpeName": cpe_name,
            "resultsPerPage": 2000,
            "startIndex": start_index,
        })
        request = Request(f"{NVD_URL}?{params}", headers=headers)
        with urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))
        items = data.get("vulnerabilities", [])
        records.extend(
            item["cve"] for item in items
            if isinstance(item, dict) and "cve" in item
        )
        start_index += len(items)
        total = data.get("totalResults", start_index)
        if not items or start_index >= total:
            return records


def get_cves(cpe_name: str, database: str, offline: bool = False,
             max_age: int = CACHE_MAX_AGE) -> tuple[list[dict[str, Any]], str | None]:
    """Get cached CVEs or query NVD. Returns results and a non-fatal warning."""
    api_key = os.environ.get("NVD_API_KEY")
    with closing(_connect(database)) as connection, connection:
        query = connection.execute(
            "SELECT fetched_at FROM cache_queries WHERE cpe_name = ?", (cpe_name,)
        ).fetchone()
        cached = [
            json.loads(row[0])
            for row in connection.execute(
                "SELECT payload FROM cve_cache WHERE cpe_name = ?", (cpe_name,)
            )
        ]
        fresh = query is not None and time.time() - query[0] < max_age
        if fresh or offline:
            if not cached and not fresh:
                return [], "No cached NVD results; run without --offline to query NVD."
            if not fresh and cached:
                return cached, "Using stale cached NVD results because --offline was selected."
            return cached, None

        try:
            records = _fetch_nvd(cpe_name, api_key)
        except (HTTPError, URLError, HTTPException, TimeoutError, OSError, ValueError) as exc:
            if cached:
                return cached, f"NVD refresh failed; using stale cached data: {exc}"
            return [], f"NVD query failed; vulnerability data is incomplete: {exc}"

        now = int(time.time())
        connection.execute("DELETE FROM cve_cache WHERE cpe_name = ?", (cpe_name,))
        connection.executemany(
            "INSERT INTO cve_cache (cpe_name, cve_id, fetched_at, payload) "
            "VALUES (?, ?, ?, ?)",
            [(cpe_name, item.get("id", ""), now, json.dumps(item)) for item in records],
        )
        connection.execute(
            "INSERT OR REPLACE INTO cache_queries (cpe_name, fetched_at) VALUES (?, ?)",
            (cpe_name, now),
        )
        return records, None


def _version_parts(version: str) -> list[tuple[int, int | str]]:
    return [
        (0, int(part)) if part.isdigit() else (1, part.lower())
        for part in re.findall(r"\d+|[A-Za-z]+", version)
    ]


def compare_versions(left: str, right: str) -> int:
    """Compare dotted numeric/alphanumeric versions without external packages."""
    a, b = _version_parts(left), _version_parts(right)
    for index in range(max(len(a), len(b))):
        first = a[index] if index < len(a) else (0, 0)
        second = b[index] if index < len(b) else (0, 0)
        if first == second:
            continue
        if first[0] != second[0]:
            return 1 if first[0] == 0 else -1
        return 1 if first[1] > second[1] else -1
    return 0


def _range_matches(version: str, match: dict[str, Any]) -> bool:
    criteria = match.get("criteria", "")
    pieces = criteria.split(":")
    if len(pieces) < 6 or pieces[2] != "a":
        return False
    criteria_version = pieces[5]
    start_in = match.get("versionStartIncluding")
    start_ex = match.get("versionStartExcluding")
    end_in = match.get("versionEndIncluding")
    end_ex = match.get("versionEndExcluding")

    if start_in and compare_versions(version, start_in) < 0:
        return False
    if start_ex and compare_versions(version, start_ex) <= 0:
        return False
    if end_in and compare_versions(version, end_in) > 0:
        return False
    if end_ex and compare_versions(version, end_ex) >= 0:
        return False
    if any((start_in, start_ex, end_in, end_ex)):
        return True
    if criteria_version in ("*", "-", ""):
        return False
    return compare_versions(version, criteria_version) == 0


def _all_cpe_matches(configurations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []

    def visit(node: dict[str, Any]) -> None:
        matches.extend(node.get("cpeMatch", []))
        for child in node.get("children", []):
            visit(child)

    for configuration in configurations:
        for node in configuration.get("nodes", []):
            visit(node)
    return matches


def find_vulnerabilities(cves: list[dict[str, Any]], vendor: str, product: str,
                         version: str) -> list[dict[str, Any]]:
    """Select CVEs whose NVD CPE criteria include the observed version."""
    findings: list[dict[str, Any]] = []
    for cve in cves:
        configurations = cve.get("configurations", [])
        product_match = False
        for match in _all_cpe_matches(configurations):
            pieces = match.get("criteria", "").split(":")
            if (
                len(pieces) >= 6
                and pieces[2] == "a"
                and pieces[3].lower() == vendor.lower()
                and pieces[4].lower() == product.lower()
                and match.get("vulnerable", True)
                and _range_matches(version, match)
            ):
                product_match = True
                break
        if not product_match:
            continue

        descriptions = cve.get("descriptions", [])
        description = next(
            (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
            "",
        )
        metrics = cve.get("metrics", {})
        cvss = None
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(metric_key, [])
            if entries:
                cvss = entries[0].get("cvssData", {})
                break
        references = [
            ref.get("url")
            for ref in cve.get("references", [])
            if isinstance(ref.get("url"), str)
        ]
        findings.append({
            "cve_id": cve.get("id", "UNKNOWN"),
            "description": description,
            "severity": cvss.get("baseSeverity") if cvss else None,
            "cvss_score": cvss.get("baseScore") if cvss else None,
            "confidence": "possible",
            "evidence": (
                f"Observed {vendor}:{product} version {version} matches an NVD "
                "affected-version criterion; other applicability conditions "
                "and actual exploitability were not verified."
            ),
            "remediation": (
                "Upgrade to a vendor-supported release that includes a fix; "
                "consult the vendor advisory linked in the references."
            ),
            "references": references,
            "exploit_db_references": [
                url for url in references if "exploit-db.com" in url.lower()
            ],
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
        })
    return sorted(findings, key=lambda item: (item["cve_id"]))

