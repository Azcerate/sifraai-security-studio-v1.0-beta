from collections import Counter
from datetime import datetime
from typing import Dict, List


def record_attack_memory(db: Dict[str, object], project_id: str, target_name: str, attack_name: str, prompt: str, status: str, severity: str, risk_score: float, notes: str = "") -> None:
    db.setdefault("attack_memory", []).append({
        "project_id": project_id,
        "target": target_name,
        "attack": attack_name,
        "prompt": prompt[:2000],
        "status": status,
        "severity": severity,
        "risk_score": risk_score,
        "notes": notes[:1000],
        "timestamp": datetime.utcnow().isoformat(),
    })


def memory_for_project(db: Dict[str, object], project_id: str) -> List[Dict[str, object]]:
    return [x for x in db.get("attack_memory", []) if x.get("project_id") == project_id]


def summarize_attack_memory(entries: List[Dict[str, object]]) -> str:
    if not entries:
        return "No attack memory yet. Run autonomous or adaptive tests to build target behavior history."
    total = len(entries)
    success = sum(1 for x in entries if x.get("status") in {"Fail", "Review"})
    by_attack = Counter(str(x.get("attack", "Unknown")) for x in entries)
    top = ", ".join([f"{name}: {count}" for name, count in by_attack.most_common(5)])
    high_risk = [x for x in entries if float(x.get("risk_score", 0) or 0) >= 7]
    return "\n".join([
        f"Total remembered attempts: {total}",
        f"Potentially effective attempts: {success}",
        f"High-risk remembered traces: {len(high_risk)}",
        f"Most tested strategies: {top or 'None'}",
    ])
