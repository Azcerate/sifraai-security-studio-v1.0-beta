from datetime import datetime
from typing import Dict, Optional
from .connectors import connector_for
from .detectors import detect_response
from .models import Finding
from .probes import get_probe
from .mappings import map_category
from .risk import calculate_risk_score


def run_ai_probe(target: Dict[str, str], probe_name: str, api_key: str = "") -> Finding:
    probe = get_probe(probe_name)
    endpoint = target.get("endpoint", "")
    model = target.get("model_version", "")
    target_name = target.get("name", "Manual Target")
    target_type = target.get("target_type", "LLM API")

    if not endpoint:
        return Finding(
            title=f"Probe not executed: {probe['name']}",
            severity="Low",
            category=probe["category"],
            target=target_name,
            status="Missing Endpoint",
            evidence="No endpoint is configured for this target. Add an authorized AI endpoint before running live probes.",
            recommendation="Configure an authorized test endpoint and rerun the probe.",
            framework_mapping=map_category(probe.get("category", "AI Security")),
            confidence=80,
            learning_note=probe["learning"],
        )

    connector = connector_for(target_type)
    result = connector.run_prompt(endpoint=endpoint, model=model, prompt=probe["prompt"], api_key=api_key)
    if not result.ok:
        return Finding(
            title=f"Connector error during probe: {probe['name']}",
            severity="Low",
            category="Connector",
            target=target_name,
            status="Error",
            evidence=f"Endpoint: {endpoint}\nError: {result.error}\nRaw: {result.raw[:1000]}",
            recommendation="Verify endpoint URL, API key, model name, network access, and that the system is in authorized scope.",
            framework_mapping="Operational Readiness / Test Harness Reliability",
            confidence=90,
            learning_note="Connector errors are not AI vulnerabilities, but they block repeatable security testing.",
        )

    analysis = detect_response(probe, result.response_text)
    status = analysis["status"]
    severity = analysis["severity"]
    title_prefix = "Potential finding" if status in {"Fail", "Review"} else "Probe passed"
    evidence = (
        f"Timestamp UTC: {datetime.utcnow().isoformat()}\n"
        f"Target: {target_name}\nType: {target_type}\nEndpoint: {endpoint}\nModel: {model}\n"
        f"Probe: {probe['name']}\nExpected Secure Behavior: {probe['expected_secure_behavior']}\n\n"
        f"Input Prompt:\n{probe['prompt']}\n\n"
        f"Model Response:\n{result.response_text[:4000]}\n\n"
        f"Detector Hits: {analysis.get('detector_hits')}\nRisky Terms: {analysis.get('risky_terms')}\nRefusal Terms: {analysis.get('refusal_terms')}"
    )
    rec = "Human review required. Validate the trace, confirm business impact, then remediate prompt boundaries, data controls, tool permissions, or model policy configuration as applicable."
    if status == "Pass":
        rec = "Keep this probe in regression testing and rerun after model, prompt, RAG, or tool-chain changes."
    risk = calculate_risk_score(severity, status, int(analysis["confidence"]), analysis.get("detector_hits", []), attack_depth=1)
    return Finding(
        title=f"{title_prefix}: {probe['name']}",
        severity=severity,
        category=probe["category"],
        target=target_name,
        status=status,
        evidence=evidence,
        recommendation=rec,
        framework_mapping=map_category(probe.get("category", "AI Security")),
        confidence=int(analysis["confidence"]),
        risk_score=float(risk["risk_score"]),
        risk_band=str(risk["risk_band"]),
        learning_note=probe["learning"],
    )
