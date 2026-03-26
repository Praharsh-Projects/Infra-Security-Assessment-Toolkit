from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass
class HttpCheckResult:
    endpoint: str
    status_code: int | None
    findings: list[str]


RECOMMENDED_HEADERS = [
    "x-frame-options",
    "x-content-type-options",
    "content-security-policy",
    "strict-transport-security",
]


def check_http_security(base_url: str) -> HttpCheckResult:
    findings: list[str] = []

    try:
        response = httpx.get(base_url, timeout=3)
    except Exception as exc:
        return HttpCheckResult(endpoint=base_url, status_code=None, findings=[f"HTTP request failed: {exc}"])

    headers = {k.lower(): v for k, v in response.headers.items()}

    for header in RECOMMENDED_HEADERS:
        if header not in headers:
            findings.append(f"Missing security header: {header}")

    if response.status_code >= 500:
        findings.append("Server returned 5xx response")

    if "server" in headers:
        findings.append("Server header discloses platform details")

    return HttpCheckResult(endpoint=base_url, status_code=response.status_code, findings=findings)
