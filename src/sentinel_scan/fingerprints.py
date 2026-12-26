"""Small, evidence-based service fingerprinting rules."""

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
    (re.compile(r"\bApache/([0-9][\w.+-]*)", re.I), "http_server", "apache", "HTTP"),
    (re.compile(r"\bnginx/([0-9][\w.+-]*)", re.I), "nginx", "nginx", "HTTP"),
    (re.compile(r"\bvsftpd\s+([0-9][\w.+-]*)", re.I), "vsftpd", "vsftpd", "FTP"),
    (re.compile(r"\bProFTPD\s+([0-9][\w.+-]*)", re.I), "proftpd", "proftpd", "FTP"),
)


def identify_service(port: int, banner: str) -> Fingerprint:
    """Identify a small set of common products from observed service text."""
    for pattern, product, vendor, service in _RULES:
        match = pattern.search(banner)
        if match:
            return Fingerprint(
                service=service,
                product=product,
                vendor=vendor,
                version=match.group(1).rstrip(".,;"),
            )

    if banner.startswith("SSH-"):
        return Fingerprint(service="SSH")
    if banner.startswith("HTTP/") or port in (80, 8080, 8000, 8888):
        return Fingerprint(service="HTTP")
    if port in (21, 2121):
        return Fingerprint(service="FTP")
    if port == 22:
        return Fingerprint(service="SSH")
    try:
        return Fingerprint(service=socket.getservbyport(port, "tcp").upper())
    except OSError:
        return Fingerprint(service="UNKNOWN")

