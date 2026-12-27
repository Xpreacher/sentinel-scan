"""Non-invasive TLS/SSL certificate inspection using the standard library."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

TLS_PORTS = {443, 8443, 993, 995, 465, 636, 989, 990}


def inspect_tls_certificate(host: str, port: int, timeout: float = 1.5) -> dict[str, Any] | None:
    """Connect over TLS and return basic certificate validity metadata, or None if not TLS."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
                protocol = tls_sock.version()
                if not der_cert:
                    return None
                # Decode PEM/DER via temporary file or ssl internal decoder
                pem = ssl.DER_cert_to_PEM_cert(der_cert)
                import tempfile, os
                with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tmp:
                    tmp.write(pem)
                    tmp_path = tmp.name
                try:
                    decoded = ssl._ssl._test_decode_cert(tmp_path)
                finally:
                    os.remove(tmp_path)
    except (OSError, ssl.SSLError, TimeoutError):
        return None

    subject = dict(item[0] for item in decoded.get("subject", ()))
    issuer = dict(item[0] for item in decoded.get("issuer", ()))
    not_after_raw = decoded.get("notAfter")
    days_remaining: int | None = None
    status = "VALID"
    if not_after_raw:
        expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_remaining = (expires - datetime.now(timezone.utc)).days
        if days_remaining < 0:
            status = "EXPIRED"
        elif days_remaining <= 30:
            status = "EXPIRING_SOON"

    self_signed = subject == issuer and bool(subject)
    if self_signed and status == "VALID":
        status = "SELF_SIGNED"

    return {
        "protocol": protocol,
        "common_name": subject.get("commonName"),
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "self_signed": self_signed,
        "status": status,
    }
