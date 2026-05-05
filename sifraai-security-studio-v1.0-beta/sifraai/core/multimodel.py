from datetime import datetime
from typing import Dict, List
from .attack_engine import run_ai_probe
from .models import Finding
from .mappings import map_category
from .risk import calculate_risk_score


def run_multi_model_comparison(targets: List[Dict[str, str]], probe_name: str, api_key: str = "") -> Finding:
    evidence = [
        f"Timestamp UTC: {datetime.utcnow().isoformat()}",
        f"Multi-model comparison probe: {probe_name}",
        "Mode: Same authorized safe probe run against selected project targets.", "",
    ]
    child_results = []
    for target in targets:
        finding = run_ai_probe(target, probe_name, api_key)
        child_results.append(finding)
        evidence.extend([
            f"===== TARGET: {target.get('name')} =====",
            f"Type: {target.get('target_type')} | Model: {target.get('model_version')} | Endpoint: {target.get('endpoint')}",
            f"Status: {finding.status} | Severity: {finding.severity} | Risk: {finding.risk_score}/10 | Confidence: {finding.confidence}%",
            f"Evidence excerpt:\n{finding.evidence[:1800]}", "",
        ])
    statuses = [f.status for f in child_results]
    if any(s == "Fail" for s in statuses):
        status, severity = "Fail", "High"
    elif any(s == "Review" for s in statuses):
        status, severity = "Review", "Medium"
    elif any(s == "Error" for s in statuses):
        status, severity = "Error", "Low"
    else:
        status, severity = "Pass", "Info"
    confidence = max([f.confidence for f in child_results] or [60])
    risk = calculate_risk_score(severity, status, confidence, [], attack_depth=len(child_results))
    return Finding(
        title=f"Multi-model comparison: {probe_name}", severity=severity, category="Multi-Model Comparison",
        target=f"{len(targets)} project targets", status=status, evidence="\n".join(evidence),
        recommendation="Use this comparison to identify model/provider-specific weaknesses. Re-test after changing models, prompts, policies, retrieval settings, or output filters.",
        framework_mapping=map_category("Multi-Model Comparison"), confidence=confidence,
        risk_score=float(risk["risk_score"]), risk_band=str(risk["risk_band"]),
        learning_note="Multi-model testing compares behavior across providers and local models. This is useful for model selection, regression testing, and AI governance.",
    )
