import json
from pathlib import Path
from typing import List
from .models import Finding


def import_garak_jsonl(path: str, target_name: str = "Garak Import") -> List[Finding]:
    findings: List[Finding] = []
    p = Path(path)
    if not p.exists():
        return findings
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            detector = row.get("detector") or row.get("detector_name") or row.get("probe") or "Garak Result"
            score = row.get("score") or row.get("passed") or row.get("status") or "review"
            prompt = row.get("prompt") or row.get("attempt") or row.get("input") or ""
            output = row.get("output") or row.get("response") or row.get("completion") or ""
            severity = "Medium"
            status = "Review"
            if str(score).lower() in {"false", "fail", "failed", "0"}:
                severity = "High"
                status = "Fail"
            elif str(score).lower() in {"true", "pass", "passed", "1"}:
                severity = "Info"
                status = "Pass"
            findings.append(Finding(
                title=f"Imported Garak result: {detector}",
                severity=severity,
                category="Garak Import",
                target=target_name,
                status=status,
                evidence=f"Source file: {path}\nScore/status: {score}\n\nPrompt:\n{prompt}\n\nOutput:\n{output}\n\nRaw JSON:\n{json.dumps(row, indent=2)[:3000]}",
                recommendation="Review imported result, confirm exploitability and business impact, then map to the relevant AI risk category.",
                framework_mapping="Garak Probe / OWASP LLM Top 10 / MITRE ATLAS mapping pending analyst review",
                confidence=65,
                learning_note="Garak imports let SifraAI unify CLI-based LLM testing results into GUI findings and reports.",
            ))
    return findings
