# SentinelScan

**Language: Python 3.10+ (Zero External Dependencies)**

SentinelScan is an authorized, non-invasive TCP service and vulnerability scanner written in pure Python. It discovers open TCP ports, fingerprints running services and likely operating systems, inspects TLS/SSL certificates, matches observed versions against NVD CVE records, and looks up exact product/version references in the Exploit-DB catalog. It **never** executes or downloads exploits.

> **Important Note on Accuracy:** Version-based CVE matches are reported as **possible**, not confirmed vulnerabilities. A service banner can be inaccurate, and a version match alone cannot prove whether a system's configuration or operating system is exploitable.

<img width="1820" height="1017" alt="image" src="https://github.com/user-attachments/assets/740369f8-0679-4183-bc12-17e55ae58821" />


## Beginner's Quick-Start Guide

### 1. Prerequisites
* **Python 3.10 or newer** installed on your computer ([python.org/downloads](https://python.org)).
* **Git** installed ([git-scm.com](https://git-scm.com)) ? *or you can click **Code -> Download ZIP** on GitHub and extract the folder.*

### 2. Download & Install
Open your terminal (**PowerShell** on Windows, or **Terminal** on Mac/Linux) and run these three commands one by one:

```sh
git clone https://github.com/Xpreacher/sentinel-scan.git
cd sentinel-scan
python -m pip install .
```

Verify that SentinelScan is installed and ready:

```sh
sentinel-scan --help
```

*(Windows tip: If `sentinel-scan` is not recognized, run `python -m sentinel_scan --help` instead.)*

---

## How to Run a Scan

### 1. Basic Scan on Your Own Computer (Safe First Test)
An explicit `--i-have-authorization` flag is required before any scan will run. To scan your own machine (`127.0.0.1`) and generate both a JSON file and an easy-to-read HTML webpage report:

```sh
sentinel-scan scan --target 127.0.0.1 --i-have-authorization --output report.json --html-output report.html
```

Open `report.html` in your web browser to view the visual scorecard.

### 2. Scan Specific Ports & Filter by Severity
Check selected ports or ranges and show only `HIGH` and `CRITICAL` findings:

```sh
sentinel-scan scan --target 192.0.2.10 --ports 22,80,443,8000-8010 --min-severity HIGH --i-have-authorization --html-output report.html
```

### 3. Scan a Local Subnet with Fast Host Discovery
Use `--discover-hosts` to quickly skip offline IP addresses before scanning ports across a network range:

```sh
sentinel-scan scan --target 192.0.2.0/24 --discover-hosts --i-have-authorization --output report.json --html-output report.html
```

### 4. Import an Existing Nmap XML Scan (`-oX`)
If you already ran an authorized Nmap scan (`nmap -sV -O -oX scan.xml <target>`), import it directly into SentinelScan to match CVEs and build an HTML report:

```sh
sentinel-scan scan --nmap-xml scan.xml --i-have-authorization --output report.json --html-output report.html
```

---

## Safety Limits & Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--target` | *(Required unless `--nmap-xml`)* | Single IP, hostname, or CIDR range (up to **256** addresses). |
| `--ports` | 23 common ports | Comma-separated ports/ranges. Default cap is **1,024** ports (pass `--allow-full-ports` to scan up to all **65,535** TCP ports). |
| `--workers` | `16` | Number of concurrent TCP probes (max **64**). |
| `--timeout` | `1.0` | Per-port connection timeout in seconds (`0.1` to `10.0`). |
| `--min-severity` | All severities | Filter CVE findings by minimum severity: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `--offline` | Off | Use only locally cached NVD and Exploit-DB data without making internet requests. |

---

## Vulnerability Data & Caching

* **Local SQLite Cache:** NVD CVE data and the official Exploit-DB CSV catalog (refreshed every 30 days) are cached locally in `~/.cache/sentinel-scan/vulnerabilities.sqlite3`.
* **Optional NVD API Key:** SentinelScan works out of the box without an API key. For faster NVD queries on large scans, set `NVD_API_KEY` in your environment:
  * **Windows (PowerShell):** `$env:NVD_API_KEY="your-api-key"`
  * **Mac / Linux:** `export NVD_API_KEY="your-api-key"`
* **Report Contents:** Reports include scan scope, duration, open services, passive OS guesses from banners, TLS/SSL certificate validity (protocol, expiration countdown, self-signed/expired status), observed banners, possible CVE matches, Exploit-DB catalog references, remediation guidance, warnings, and scan limitations.

---

## Development & Running Tests

To run the automated unit test suite locally without reinstalling the package:

* **Windows (PowerShell):**
  ```powershell
  $env:PYTHONPATH="src"; python -m unittest discover -s tests -v
  ```
* **Mac / Linux:**
  ```sh
  PYTHONPATH=src python -m unittest discover -s tests -v
  ```
