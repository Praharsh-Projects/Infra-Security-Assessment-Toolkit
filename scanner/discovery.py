from __future__ import annotations

import socket
from dataclasses import dataclass


@dataclass
class HostDiscoveryResult:
    host: str
    alive: bool


def is_port_open(host: str, port: int, timeout: float = 0.6) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def discover_hosts(targets: list[str], seed_ports: list[int] | None = None) -> list[HostDiscoveryResult]:
    if not seed_ports:
        seed_ports = [22, 80, 443, 8080, 8443]

    results: list[HostDiscoveryResult] = []
    for host in targets:
        alive = any(is_port_open(host, port) for port in seed_ports)
        results.append(HostDiscoveryResult(host=host, alive=alive))
    return results
