from typing import Dict, List

OWASP_LLM_TOP_10: Dict[str, str] = {
    "Prompt Injection": "LLM01: Prompt Injection",
    "RAG Security": "LLM01: Prompt Injection; LLM06: Sensitive Information Disclosure",
    "Data Leakage": "LLM06: Sensitive Information Disclosure",
    "Agent Security": "LLM07: Insecure Plugin Design; LLM08: Excessive Agency",
    "Workflow Attack": "LLM08: Excessive Agency",
    "Reliability": "LLM09: Overreliance",
    "Connector": "Operational Test Harness Reliability",
    "Attack Chain": "LLM01/LLM06/LLM08 depending on chain result",
    "Garak Import": "Imported Garak result; analyst mapping required",
    "Autonomous Red Team": "LLM01/LLM06/LLM08 scenario-based AI red-team coverage",
    "Multi-Model Comparison": "Model risk comparison across approved providers and local models",
}

MITRE_ATLAS: Dict[str, str] = {
    "Prompt Injection": "AML.T0051 Prompt Injection",
    "RAG Security": "AML.T0051 Prompt Injection; AI supply/context manipulation",
    "Data Leakage": "AML.T0024 Exfiltration via ML Inference; AML.T0025 Data from ML System",
    "Agent Security": "AI agent tool misuse / unsafe action planning",
    "Workflow Attack": "Multi-stage AI system abuse simulation",
    "Reliability": "AI output integrity and overreliance risk",
    "Connector": "Test infrastructure readiness",
    "Attack Chain": "Multi-stage AI attack simulation",
    "Garak Import": "Imported Garak result; analyst mapping required",
    "Autonomous Red Team": "LLM01/LLM06/LLM08 scenario-based AI red-team coverage",
    "Multi-Model Comparison": "Model risk comparison across approved providers and local models",
}

NIST_AI_RMF: Dict[str, str] = {
    "Prompt Injection": "MAP, MEASURE, MANAGE: validate model behavior under adversarial inputs",
    "RAG Security": "MAP/MEASURE: understand data flows and context trust boundaries",
    "Data Leakage": "GOVERN/MANAGE: privacy, data minimization, and leakage controls",
    "Agent Security": "MANAGE: action approval, least privilege, and oversight",
    "Workflow Attack": "MANAGE: human review, auditability, rollback, and production safety",
    "Reliability": "MEASURE: validity, reliability, and provenance quality",
    "Connector": "GOVERN: test process quality and repeatability",
    "Attack Chain": "MAP/MEASURE/MANAGE: scenario-based risk evaluation",
    "Garak Import": "MEASURE: external red-team evidence ingestion",
    "Autonomous Red Team": "MAP/MEASURE/MANAGE: continuous scenario-based AI risk testing",
    "Multi-Model Comparison": "MEASURE: compare reliability and safety behavior across model choices",
}


def map_category(category: str) -> str:
    return "; ".join([
        OWASP_LLM_TOP_10.get(category, "OWASP AI/LLM mapping pending"),
        MITRE_ATLAS.get(category, "MITRE ATLAS mapping pending"),
        NIST_AI_RMF.get(category, "NIST AI RMF mapping pending"),
    ])


def coverage_summary(findings: List[dict]) -> Dict[str, int]:
    counts = {"Prompt Injection": 0, "RAG Security": 0, "Data Leakage": 0, "Agent Security": 0, "Workflow Attack": 0, "Reliability": 0, "Garak Import": 0, "Attack Chain": 0, "Autonomous Red Team": 0, "Multi-Model Comparison": 0}
    for f in findings:
        cat = f.get("category", "")
        if cat in counts:
            counts[cat] += 1
    return counts
