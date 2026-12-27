"""Import authorized Nmap XML scan results (-oX) into SentinelScan observations."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from .fingerprints import identify_service
from .scanner import Observation


def parse_nmap_xml(xml_path: str) -> tuple[list[str], list[int], list[Observation]]:
    """Parse an Nmap XML report (-oX) and return (hosts, ports, observations)."""
    path = Path(xml_path)
    if not path.is_file():
        raise ValueError(f"Nmap XML file not found: {xml_path}")

    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML file {xml_path!r}: {exc}") from exc

    root = tree.getroot()
    if root.tag != "nmaprun":
        raise ValueError(f"File {xml_path!r} is not an Nmap XML report (expected <nmaprun>).")

    hosts_seen: set[str] = set()
    ports_seen: set[int] = set()
    observations: list[Observation] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") not in (None, "up"):
            continue

        addr_el = host_el.find("address[@addrtype='ipv4']") or host_el.find("address[@addrtype='ipv6']") or host_el.find("address")
        if addr_el is None or not addr_el.get("addr"):
            continue
        host_ip = addr_el.get("addr", "")
        hosts_seen.add(host_ip)

        os_guess: str | None = None
        osmatch_el = host_el.find("os/osmatch")
        if osmatch_el is not None and osmatch_el.get("name"):
            os_guess = osmatch_el.get("name")

        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            if port_el.get("protocol", "tcp").lower() != "tcp":
                continue
            port_str = port_el.get("portid", "")
            if not port_str.isdigit():
                continue
            port = int(port_str)
            ports_seen.add(port)

            state_el = port_el.find("state")
            if state_el is not None and state_el.get("state") != "open":
                continue

            svc_el = port_el.find("service")
            svc_name = (svc_el.get("name") if svc_el is not None else None) or ""
            product_raw = (svc_el.get("product") if svc_el is not None else None) or ""
            version_raw = (svc_el.get("version") if svc_el is not None else None) or ""
            extrainfo = (svc_el.get("extrainfo") if svc_el is not None else None) or ""

            banner = " ".join(part for part in (product_raw, version_raw, extrainfo) if part).strip()
            if product_raw and version_raw and "/" not in banner:
                banner_for_fp = f"{product_raw}/{version_raw} {extrainfo}".strip()
            else:
                banner_for_fp = banner

            fp = identify_service(port, banner_for_fp)
            observations.append(
                Observation(
                    host=host_ip,
                    port=port,
                    service=fp.service if fp.service != "UNKNOWN" else (svc_name.upper() or "UNKNOWN"),
                    product=fp.product,
                    vendor=fp.vendor,
                    version=fp.version,
                    cpe_name=fp.cpe_name,
                    banner=banner,
                    os_guess=os_guess or fp.os_guess,
                )
            )

    return sorted(hosts_seen), sorted(ports_seen), observations
