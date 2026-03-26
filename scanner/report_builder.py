from __future__ import annotations

from collections import Counter


def build_technical_report(scan_result: dict) -> str:
    lines = [
        "# Internal Network & Host Security Assessment - Technical Report",
        "",
        f"- Scan timestamp: {scan_result.get('timestamp_utc', '')}",
        f"- Targets: {', '.join(scan_result.get('targets', []))}",
        f"- Hosts discovered: {scan_result.get('hosts_discovered', 0)}",
        f"- Findings count: {len(scan_result.get('findings', []))}",
        "",
        "## Findings",
        "",
    ]

    for finding in scan_result.get("findings", []):
        lines.extend(
            [
                f"### {finding['id']} - {finding['title']}",
                f"- Risk: {finding['risk']} (score {finding['score']})",
                f"- Endpoint: {finding['endpoint']}",
                f"- Evidence: {finding['evidence']}",
                f"- Remediation: {finding['remediation']}",
                "",
            ]
        )

    if not scan_result.get("findings"):
        lines.append("No findings were detected in the configured checks.")

    return "\n".join(lines)


def build_executive_summary(scan_result: dict) -> str:
    counter = Counter(item["risk"] for item in scan_result.get("findings", []))

    lines = [
        "# Executive Summary - Internal Security Assessment",
        "",
        f"Targets assessed: {', '.join(scan_result.get('targets', []))}",
        f"Total findings: {len(scan_result.get('findings', []))}",
        "",
        "## Risk Distribution",
        f"- High: {counter.get('High', 0)}",
        f"- Medium: {counter.get('Medium', 0)}",
        f"- Low: {counter.get('Low', 0)}",
        f"- Info: {counter.get('Info', 0)}",
        "",
        "## Summary",
        "This report reflects a controlled lab assessment and should not be interpreted as a production penetration test.",
    ]

    return "\n".join(lines)
