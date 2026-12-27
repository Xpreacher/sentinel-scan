"""Conservative TCP connect scanning, host discovery, and banner collection."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Iterable

from .fingerprints import Fingerprint, identify_service
from .tls_check import TLS_PORTS, inspect_tls_certificate

DEFAULT_PORTS = (21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
                 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
                 9200, 27017)
DISCOVERY_PORTS = (22, 80, 443, 445, 3389, 8080)
MAX_TARGETS = 256
MAX_PORTS = 1024
MAX_WORKERS = 64


@dataclass(frozen=True)
class Observation:
    host: str
    port: int
    service: str
    product: str | None
    vendor: str | None
    version: str | None
    cpe_name: str | None
    banner: str
    os_guess: str | None = None
    tls_info: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def parse_ports(spec: str, max_ports: int = MAX_PORTS) -> tuple[int, ...]:
    """Parse comma-separated ports and inclusive ranges."""
    ports: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            raise ValueError("Port list contains an empty item.")
        bounds = token.split("-")
        if len(bounds) not in (1, 2):
            raise ValueError(f"Invalid port item: {token}")
        try:
            start = int(bounds[0])
            end = int(bounds[-1])
        except ValueError as exc:
            raise ValueError(f"Invalid port item: {token}") from exc
        if start < 1 or end > 65535 or end < start:
            raise ValueError(f"Port range must be within 1-65535: {token}")
        ports.update(range(start, end + 1))
        if len(ports) > max_ports:
            raise ValueError(f"At most {max_ports} distinct ports may be scanned.")
    return tuple(sorted(ports))


def resolve_targets(target: str) -> tuple[str, ...]:
    """Resolve one host/IP or a deliberately bounded CIDR range."""
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        try:
            addresses = {
                item[4][0]
                for item in socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            }
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve target {target!r}: {exc}") from exc
        if not addresses:
            raise ValueError(f"Target {target!r} resolved to no addresses.")
        return tuple(sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version,
                                                           int(ipaddress.ip_address(value)))))

    if network.num_addresses > MAX_TARGETS:
        raise ValueError(
            f"Target range contains {network.num_addresses} addresses; "
            f"the maximum is {MAX_TARGETS}."
        )
    return tuple(str(address) for address in network.hosts())


def _is_host_alive(host: str, probe_ports: tuple[int, ...], timeout: float) -> bool:
    for port in probe_ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            # Active TCP reset proves the host is reachable on the network
            return True
        except (OSError, TimeoutError):
            continue
    return False


def discover_live_hosts(hosts: Iterable[str], ports: Iterable[int] = DISCOVERY_PORTS,
                        timeout: float = 0.4, workers: int = 32) -> tuple[str, ...]:
    """Quickly filter a host list down to responsive targets before deep port scans."""
    host_list = list(hosts)
    if len(host_list) <= 1:
        return tuple(host_list)
    probe_ports = tuple(dict.fromkeys([*DISCOVERY_PORTS, *list(ports)[:4]]))
    live: list[str] = []
    with ThreadPoolExecutor(max_workers=min(workers, MAX_WORKERS)) as executor:
        futures = {
            executor.submit(_is_host_alive, host, probe_ports, min(timeout, 0.5)): host
            for host in host_list
        }
        for future in as_completed(futures):
            if future.result():
                live.append(futures[future])
    return tuple(
        sorted(
            live,
            key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))),
        )
    )


def _read_banner(sock: socket.socket, host: str, port: int) -> str:
    sock.settimeout(0.35)
    if port in (80, 8000, 8080, 8888):
        try:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii"))
        except OSError:
            return ""
    try:
        data = sock.recv(2048)
    except (socket.timeout, OSError):
        return ""
    return data.decode("utf-8", errors="replace").strip()[:2048]


def _probe(host: str, port: int, timeout: float) -> Observation | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = _read_banner(sock, host, port)
    except (OSError, TimeoutError):
        return None
    fingerprint: Fingerprint = identify_service(port, banner)
    tls_info = inspect_tls_certificate(host, port, timeout=timeout) if port in TLS_PORTS else None
    return Observation(
        host=host,
        port=port,
        service=fingerprint.service,
        product=fingerprint.product,
        vendor=fingerprint.vendor,
        version=fingerprint.version,
        cpe_name=fingerprint.cpe_name,
        banner=banner,
        os_guess=fingerprint.os_guess,
        tls_info=tls_info,
    )


def scan(hosts: Iterable[str], ports: Iterable[int], timeout: float,
         workers: int) -> list[Observation]:
    """Run bounded TCP connect probes and return open-port observations."""
    if not 0.1 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.1 and 10 seconds.")
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Workers must be between 1 and {MAX_WORKERS}.")
    jobs = [(host, port) for host in hosts for port in ports]
    observations: list[Observation] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_probe, host, port, timeout) for host, port in jobs]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                observations.append(result)
    return sorted(
        observations,
        key=lambda item: (
            ipaddress.ip_address(item.host).version,
            int(ipaddress.ip_address(item.host)),
            item.port,
        ),
    )
