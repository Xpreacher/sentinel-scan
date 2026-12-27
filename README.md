# SentinelScan

**Language: Python 3.10+**

SentinelScan is an authorized, non-invasive TCP service and vulnerability
scanner written in Python. It discovers open ports, makes a limited set of
service/version fingerprints, matches observed versions against NVD CVE
records, and looks up exact product/version text in the Exploit-DB catalog. It
does **not** execute or download exploits.

Version-based matches are reported as **possible**, not confirmed
vulnerabilities. A service banner can be inaccurate, and a match alone cannot
establish configuration, operating-system, or exploitability prerequisites.

## Install

Requires Python 3.10 or newer. The scanner uses only the Python standard
library.

```sh
python -m pip install .
sentinel-scan --help
```

## Scan an authorized target

An explicit authorization acknowledgement is required:

```sh
sentinel-scan scan \
  --target 192.0.2.10 \
  --i-have-authorization \
  --output report.json \
  --html-output report.html \
  --min-severity HIGH
```

Scan selected ports or an inclusive range:

```sh
sentinel-scan scan \
  --target 192.0.2.0/24 \
  --ports 22,80,443,8000-8010 \
  --i-have-authorization \
  --output report.json
```

Targets are limited to at most 256 resolved IP addresses, ports to at most
1024, and concurrency to 64 probes. The default scan checks a short list of
common TCP ports with 16 workers and a one-second connect timeout. The scanner
does not perform UDP, stealth, brute-force, or exploit probes.

NVD data is looked up for recognized service versions and cached in
`~/.cache/sentinel-scan/vulnerabilities.sqlite3`. Set `NVD_API_KEY` in the
environment to use an NVD API key and its higher rate limits. To use only
previously cached data, pass `--offline`; missing or stale cache data is
reported as a warning. An offline run never silently treats a missing cache
as a clean result.

The JSON report (and optional standalone HTML report via `--html-output`) includes resolved scope, open services, observed banners,
possible CVE matches (optionally filtered with `--min-severity`), version-specific Exploit-DB catalog references, NVD and
vendor-reference links, remediation guidance, warnings, and scan limitations.
Exploit-DB references are based on product/version text in catalog descriptions;
they are not proof that an exploit applies to the scanned system, and are not
the authority for remediation. The official Exploit-DB CSV catalog is cached
locally in the same SQLite database and refreshed every 30 days. NVD and
Exploit-DB lookup failures are reported as warnings rather than clean results.

## Development

Run the focused test suite without installing the package:

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```