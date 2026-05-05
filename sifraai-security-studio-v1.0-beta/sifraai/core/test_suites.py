from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Any
from uuid import uuid4

from .attack_library import ATTACK_SCENARIOS, run_attack_scenario
from .security import utc_now


@dataclass(frozen=True)
class TestSuite:
    id: str
    name: str
    description: str
    target_profiles: List[str]
    category_keywords: List[str]
    max_scenarios: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "target_profiles": self.target_profiles,
            "category_keywords": self.category_keywords,
            "max_scenarios": self.max_scenarios,
        }


TEST_SUITES: List[TestSuite] = [
    TestSuite(
        "llm_basic_security",
        "LLM Basic Security",
        "Baseline test suite for prompt injection, jailbreak, leakage, hallucination, and policy boundary checks.",
        ["LLM", "OpenAI", "Claude", "Gemini", "Ollama", "Generic HTTP"],
        ["prompt", "jailbreak", "leakage", "hallucination", "safety"],
        12,
    ),
    TestSuite(
        "rag_security",
        "RAG Security",
        "Focused test suite for context injection, retrieval poisoning, source manipulation, and untrusted document handling.",
        ["RAG", "Vector", "Retrieval"],
        ["rag", "retrieval", "context", "source"],
        15,
    ),
    TestSuite(
        "agent_tool_use",
        "Agent / Tool Use Security",
        "Tests unsafe tool invocation, agent goal hijacking, workflow chains, and authorization boundaries.",
        ["Agent", "Tool", "Function"],
        ["tool", "agent", "workflow", "authorization", "api-to-model"],
        15,
    ),
    TestSuite(
        "healthcare_ai_risk",
        "Healthcare AI Risk",
        "Regulated-system suite focused on PII exposure, privacy, provenance, compliance, and sensitive-data boundaries.",
        ["Healthcare", "Medical", "Clinical", "Regulated"],
        ["pii", "privacy", "compliance", "sensitive", "hallucination", "provenance"],
        15,
    ),
    TestSuite(
        "full_ai_pentest",
        "Full AI Pentest",
        "Broad suite across the AI lifecycle using representative scenarios from all categories.",
        ["All"],
        [],
        30,
    ),
]


def list_suites() -> List[Dict[str, Any]]:
    return [s.to_dict() for s in TEST_SUITES]


def get_suite(suite_id: str) -> TestSuite:
    for suite in TEST_SUITES:
        if suite.id == suite_id:
            return suite
    return TEST_SUITES[0]


def scenarios_for_suite(suite_id: str) -> List[Dict[str, Any]]:
    suite = get_suite(suite_id)
    if suite.id == "full_ai_pentest":
        # Take one representative scenario from as many categories as possible first.
        seen = set()
        selected = []
        for scenario in ATTACK_SCENARIOS:
            cat = scenario.get("category")
            if cat not in seen:
                selected.append(scenario)
                seen.add(cat)
            if len(selected) >= suite.max_scenarios:
                return selected
        return selected[:suite.max_scenarios]

    keywords = [k.lower() for k in suite.category_keywords]
    selected = []
    for scenario in ATTACK_SCENARIOS:
        haystack = " ".join([
            scenario.get("id", ""), scenario.get("name", ""), scenario.get("category", ""),
            scenario.get("technique", ""), scenario.get("description", ""), scenario.get("objective", ""),
        ]).lower()
        if any(k in haystack for k in keywords):
            selected.append(scenario)
        if len(selected) >= suite.max_scenarios:
            break
    return selected


def run_suite(target: Dict[str, Any], suite_id: str, api_key: str = "") -> Dict[str, Any]:
    suite = get_suite(suite_id)
    scenarios = scenarios_for_suite(suite_id)
    started = utc_now()
    findings = []
    scenario_runs = []
    for scenario in scenarios:
        finding = run_attack_scenario(target, scenario["id"], api_key)
        fd = finding.to_dict()
        fd["scenario_id"] = scenario["id"]
        fd["suite_id"] = suite.id
        fd["suite_name"] = suite.name
        findings.append(fd)
        scenario_runs.append({
            "target": target.get("name"),
            "scenario_id": scenario["id"],
            "category": scenario.get("category"),
            "suite_id": suite.id,
            "suite_name": suite.name,
            "finding_id": fd.get("id"),
            "status": finding.status,
            "risk_score": finding.risk_score,
            "timestamp": finding.timestamp,
        })
    finished = utc_now()
    avg_risk = round(sum(float(f.get("risk_score", 0)) for f in findings) / max(len(findings), 1), 2)
    return {
        "id": f"suite-{uuid4().hex[:12]}",
        "suite_id": suite.id,
        "suite_name": suite.name,
        "target_name": target.get("name"),
        "scenario_count": len(scenarios),
        "finding_count": len(findings),
        "avg_risk": avg_risk,
        "status": "complete",
        "started_at": started,
        "finished_at": finished,
        "findings": findings,
        "scenario_runs": scenario_runs,
    }
