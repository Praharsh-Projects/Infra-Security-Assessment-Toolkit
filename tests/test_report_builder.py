from scanner.report_builder import build_executive_summary, build_technical_report


SAMPLE = {
    "timestamp_utc": "2026-03-26T11:20:00+00:00",
    "targets": ["127.0.0.1"],
    "hosts_discovered": 1,
    "findings": [
        {
            "id": "INF-001",
            "title": "HTTP Security Configuration Weakness",
            "risk": "Medium",
            "score": 5,
            "endpoint": "http://127.0.0.1:8080",
            "evidence": "Missing security header",
            "remediation": "Apply secure headers",
        }
    ],
}


def test_report_rendering() -> None:
    technical = build_technical_report(SAMPLE)
    executive = build_executive_summary(SAMPLE)
    assert "INF-001" in technical
    assert "Risk Distribution" in executive
