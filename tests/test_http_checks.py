from checks.http_checks import HttpCheckResult


def test_http_check_structure() -> None:
    sample = HttpCheckResult(endpoint="http://localhost", status_code=200, findings=["Missing security header"])
    assert sample.endpoint.startswith("http")
    assert sample.status_code == 200
    assert "Missing" in sample.findings[0]
