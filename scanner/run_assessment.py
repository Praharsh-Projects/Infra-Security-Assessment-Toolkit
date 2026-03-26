from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from checks.http_checks import check_http_security
from checks.ssh_checks import inspect_ssh_banner
from checks.tls_checks import check_tls
from scanner.discovery import discover_hosts
from scanner.report_builder import build_executive_summary, build_technical_report
from scanner.risk import classify_risk
from scanner.service_map import map_services


def run(targets: list[str], ports: list[int]) -> dict:
    host_results = discover_hosts(targets, seed_ports=ports)
    alive_hosts = [result.host for result in host_results if result.alive]

    findings: list[dict] = []
    finding_counter = 1

    for host in alive_hosts:
        services = map_services(host, ports)
        for service in services:
            if not service.open:
                continue

            if service.service in {"http", "http-alt"}:
                url = f"http://{host}:{service.port}"
                http_result = check_http_security(url)
                for finding_text in http_result.findings:
                    risk, score = classify_risk(finding_text)
                    findings.append(
                        {
                            "id": f"INF-{finding_counter:03d}",
                            "title": "HTTP Security Configuration Weakness",
                            "risk": risk,
                            "score": score,
                            "endpoint": url,
                            "evidence": finding_text,
                            "remediation": "Apply secure headers and minimize exposed server metadata.",
                        }
                    )
                    finding_counter += 1

            if service.service in {"ssh", "ssh-alt"}:
                ssh_result = inspect_ssh_banner(host, service.port, service.banner)
                for finding_text in ssh_result.findings:
                    risk, score = classify_risk(finding_text)
                    findings.append(
                        {
                            "id": f"INF-{finding_counter:03d}",
                            "title": "SSH Exposure / Configuration Concern",
                            "risk": risk,
                            "score": score,
                            "endpoint": ssh_result.endpoint,
                            "evidence": finding_text,
                            "remediation": "Upgrade SSH, restrict exposure, and enforce secure configuration baseline.",
                        }
                    )
                    finding_counter += 1

            if service.service in {"https", "https-alt"}:
                tls_result = check_tls(host, service.port)
                for finding_text in tls_result.findings:
                    risk, score = classify_risk(finding_text)
                    findings.append(
                        {
                            "id": f"INF-{finding_counter:03d}",
                            "title": "TLS Security Concern",
                            "risk": risk,
                            "score": score,
                            "endpoint": tls_result.endpoint,
                            "evidence": finding_text,
                            "remediation": "Use modern TLS versions and maintain valid certificates.",
                        }
                    )
                    finding_counter += 1

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "targets": targets,
        "ports": ports,
        "hosts_discovered": len(alive_hosts),
        "findings": findings,
    }


def save_outputs(scan_result: dict) -> None:
    evidence_dir = Path("evidence")
    reports_dir = Path("reports")

    evidence_dir.mkdir(exist_ok=True)
    reports_dir.mkdir(exist_ok=True)

    (evidence_dir / "latest_scan.json").write_text(json.dumps(scan_result, indent=2), encoding="utf-8")
    (reports_dir / "latest_technical_report.md").write_text(build_technical_report(scan_result), encoding="utf-8")
    (reports_dir / "latest_executive_summary.md").write_text(build_executive_summary(scan_result), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Internal network and host security assessment toolkit")
    parser.add_argument("--targets", default="127.0.0.1", help="Comma-separated host targets")
    parser.add_argument("--ports", default="22,80,443,8080,8443,2222", help="Comma-separated ports")
    args = parser.parse_args()

    targets = [item.strip() for item in args.targets.split(",") if item.strip()]
    ports = [int(item.strip()) for item in args.ports.split(",") if item.strip()]

    result = run(targets, ports)
    save_outputs(result)
    print(json.dumps(result, indent=2))
