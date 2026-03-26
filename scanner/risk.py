from __future__ import annotations


def classify_risk(finding_text: str) -> tuple[str, int]:
    lowered = finding_text.lower()

    if "expired" in lowered or "outdated ssh" in lowered:
        return ("High", 8)
    if "missing security header" in lowered or "legacy tls" in lowered:
        return ("Medium", 5)
    if "discloses" in lowered or "no ssh banner" in lowered:
        return ("Low", 3)
    if "failed" in lowered:
        return ("Info", 1)
    return ("Low", 2)
