from scanner.risk import classify_risk


def test_risk_classifier() -> None:
    assert classify_risk("Certificate expired")[0] == "High"
    assert classify_risk("Missing security header: x-frame-options")[0] == "Medium"
    assert classify_risk("Server header discloses platform details")[0] == "Low"
    assert classify_risk("TLS handshake failed")[0] == "Info"
