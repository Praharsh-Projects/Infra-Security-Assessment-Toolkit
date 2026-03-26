from __future__ import annotations

import socket
from dataclasses import dataclass


@dataclass
class ServiceInfo:
    host: str
    port: int
    open: bool
    service: str
    banner: str


def classify_service(port: int) -> str:
    mapping = {
        22: "ssh",
        80: "http",
        443: "https",
        8080: "http-alt",
        8443: "https-alt",
        3306: "mysql",
        5432: "postgres",
        6379: "redis",
        2222: "ssh-alt",
    }
    return mapping.get(port, "unknown")


def read_banner(host: str, port: int, timeout: float = 0.7) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            try:
                data = sock.recv(256)
                return data.decode("utf-8", errors="ignore").strip()
            except Exception:
                return ""
    except Exception:
        return ""


def map_services(host: str, ports: list[int]) -> list[ServiceInfo]:
    services: list[ServiceInfo] = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.6)
            is_open = sock.connect_ex((host, port)) == 0

        banner = read_banner(host, port) if is_open else ""
        services.append(
            ServiceInfo(
                host=host,
                port=port,
                open=is_open,
                service=classify_service(port),
                banner=banner,
            )
        )
    return services
