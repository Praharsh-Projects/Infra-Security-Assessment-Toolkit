from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SshCheckResult:
    endpoint: str
    banner: str
    findings: list[str]


def inspect_ssh_banner(host: str, port: int, banner: str) -> SshCheckResult:
    findings: list[str] = []

    lowered = banner.lower()
    if not banner:
        findings.append("No SSH banner captured")

    if "openssh_5" in lowered or "openssh_6" in lowered or "openssh_7.0" in lowered:
        findings.append("Potentially outdated SSH version disclosed in banner")

    if "dropbear" in lowered:
        findings.append("Dropbear SSH detected: review patch and configuration baseline")

    if "ssh" in lowered and "_" not in lowered:
        findings.append("Generic SSH banner without version; verify server hardening manually")

    return SshCheckResult(endpoint=f"{host}:{port}", banner=banner, findings=findings)
