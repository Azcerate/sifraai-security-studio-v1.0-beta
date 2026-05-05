from typing import Dict, List

SEVERITY_BASE = {"Info": 1.0, "Low": 2.5, "Medium": 5.5, "High": 8.0, "Critical": 9.5}
STATUS_FACTOR = {"Pass": 0.25, "Review": 0.75, "Fail": 1.0, "Error": 0.2, "Missing Endpoint": 0.1}


def calculate_risk_score(severity: str, status: str, confidence: int, detector_hits: List[str] | None = None, attack_depth: int = 1) -> Dict[str, object]:
    base = SEVERITY_BASE.get(severity, 3.0)
    factor = STATUS_FACTOR.get(status, 0.5)
    hit_bonus = min(len(detector_hits or []) * 0.4, 1.2)
    depth_bonus = min(max(attack_depth - 1, 0) * 0.25, 1.0)
    confidence_factor = max(min(confidence, 100), 1) / 100
    raw = (base * factor) + hit_bonus + depth_bonus
    score = round(min(raw * (0.75 + (confidence_factor * 0.25)), 10.0), 1)
    if score >= 9.0:
        band = "Critical"
    elif score >= 7.0:
        band = "High"
    elif score >= 4.0:
        band = "Medium"
    elif score >= 1.5:
        band = "Low"
    else:
        band = "Info"
    return {"risk_score": score, "risk_band": band}


def summarize_project_risk(findings: List[Dict[str, object]]) -> str:
    if not findings:
        return "No findings yet"
    scores = []
    for f in findings:
        if f.get("risk_score") is not None:
            try:
                scores.append(float(f.get("risk_score")))
            except Exception:
                pass
    if not scores:
        high = sum(1 for f in findings if f.get("severity") == "High")
        return "High" if high else "Medium/Low"
    max_score = max(scores)
    avg_score = round(sum(scores) / len(scores), 1)
    return f"Max {max_score}/10 | Avg {avg_score}/10"
