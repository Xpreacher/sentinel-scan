"""Small, evidence-based service and passive OS fingerprinting rules."""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class Fingerprint:
    service: str
    product: str | None = None
    vendor: str | None = None
    version: str | None = None
    os_guess: str | None = None

    @property
    def cpe_name(self) -> str | None:
        if not (self.vendor and self.product and self.version):
            return None
        return (
            f"cpe:2.3:a:{self.vendor}:{self.product}:{self.version}:"
            "*:*:*:*:*:*:*"
        )


_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"\bOpenSSH[_ ]([0-9][\w.+-]*)", re.I), "openssh", "openbsd", "SSH"),
    (re.compile(r"\bDropbear[_ ]sshd[_ ]([0-9][\w.+-]*)", re.I), "dropbear_ssh", "dropbear_ssh_project", "SSH"),
    (re.compile(r"\bApache/([0-9][\w.+-]*)", re.I), "http_server", "apache", "HTTP"),
    (re.compile(r"\bnginx/([0-9][\w.+-]*)", re.I), "nginx", "nginx", "HTTP"),
    (re.compile(r"\bMicrosoft-IIS/([0-9][\w.+-]*)", re.I), "internet_information_services", "microsoft", "HTTP"),
    (re.compile(r"\bvsftpd\s+([0-9][\w.+-]*)", re.I), "vsftpd", "vsftpd", "FTP"),
    (re.compile(r"\bProFTPD\s+([0-9][\w.+-]*)", re.I), "proftpd", "proftpd", "FTP"),
    (re.compile(r"\bPure-FTPd\s+([0-9][\w.+-]*)", re.I), "pure-ftpd", "pureftpd", "FTP"),
    (re.compile(r"\bPostfix\b.*?([0-9]+\.[0-9]+\.[0-9]+)", re.I), "postfix", "postfix", "SMTP"),
    (re.compile(r"\bExim\s+([0-9][\w.+-]*)", re.I), "exim", "exim", "SMTP"),
    (re.compile(r"\bDovecot\b.*?([0-9]+\.[0-9]+\.[0-9]+)", re.I), "dovecot", "dovecot", "IMAP"),
    (re.compile(r"\bMariaDB-([0-9][\w.+-]*)", re.I), "mariadb", "mariadb", "MYSQL"),
    (re.compile(r"\b([0-9]+\.[0-9]+\.[0-9]+)-MySQL\b", re.I), "mysql", "oracle", "MYSQL"),
    (re.compile(r"\bPostgreSQL\s+([0-9][\w.+-]*)", re.I), "postgresql", "postgresql", "POSTGRESQL"),
    (re.compile(r"redis_version:([0-9][\w.+-]*)", re.I), "redis", "redis", "REDIS"),
)

_OS_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bUbuntu\b", re.I), "Ubuntu Linux"),
    (re.compile(r"\bDebian\b", re.I), "Debian Linux"),
    (re.compile(r"\b(?:CentOS|Red Hat|RHEL|Fedora|el[789])\b", re.I), "Red Hat / CentOS Linux"),
    (re.compile(r"\bFreeBSD\b", re.I), "FreeBSD"),
    (re.compile(r"\bOpenBSD\b", re.I), "OpenBSD"),
    (re.compile(r"\b(?:Microsoft-IIS|Windows|Win32|Win64|MICROSOFT-DS)\b", re.I), "Windows"),
    (re.compile(r"\b(?:Darwin|macOS)\b", re.I), "macOS"),
)


def guess_os(banner: str, service: str = "") -> str | None:
    """Passively infer a likely OS from banner text without active probing."""
    combined = f"{banner} {service}".strip()
    if not combined:
        return None
    for pattern, label in _OS_HINTS:
        if pattern.search(combined):
            return label
    return None


def identify_service(port: int, banner: str) -> Fingerprint:
    """Identify common products and passive OS clues from observed service text."""
    for pattern, product, vendor, service in _RULES:
        match = pattern.search(banner)
        if match:
            return Fingerprint(
                service=service,
                product=product,
                vendor=vendor,
                version=match.group(1).rstrip(".,;"),
                os_guess=guess_os(banner, service),
            )

    if banner.startswith("SSH-"):
        service = "SSH"
    elif banner.startswith("HTTP/") or port in (80, 8080, 8000, 8888):
        service = "HTTP"
    elif port in (21, 2121):
        service = "FTP"
    elif port == 22:
        service = "SSH"
    elif port in (25, 587):
        service = "SMTP"
    elif port == 6379:
        service = "REDIS"
    else:
        try:
            service = socket.getservbyport(port, "tcp").upper()
        except OSError:
            service = "UNKNOWN"
    return Fingerprint(service=service, os_guess=guess_os(banner, service))
