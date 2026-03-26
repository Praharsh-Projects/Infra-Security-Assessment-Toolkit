from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class TlsCheckResult:
    endpoint: str
    protocol: str
    cert_subject: str
    days_to_expiry: int | None
    findings: list[str]


def check_tls(host: str, port: int) -> TlsCheckResult:
    findings: list[str] = []
    protocol = "unknown"
    cert_subject = ""
    days_to_expiry: int | None = None

    context = ssl.create_default_context()

    try:
        with socket.create_connection((host, port), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                protocol = tls_sock.version() or "unknown"
                cert = tls_sock.getpeercert()

                subject = cert.get("subject", ())
                cert_subject = ", ".join("=".join(item) for group in subject for item in group)

                not_after = cert.get("notAfter")
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_to_expiry = (expiry - datetime.now(timezone.utc)).days
                    if days_to_expiry < 0:
                        findings.append("Certificate expired")
                    elif days_to_expiry < 30:
                        findings.append("Certificate expires within 30 days")

                if protocol in {"TLSv1", "TLSv1.1"}:
                    findings.append("Legacy TLS protocol in use")
    except Exception as exc:
        findings.append(f"TLS handshake failed: {exc}")

    return TlsCheckResult(
        endpoint=f"{host}:{port}",
        protocol=protocol,
        cert_subject=cert_subject,
        days_to_expiry=days_to_expiry,
        findings=findings,
    )
