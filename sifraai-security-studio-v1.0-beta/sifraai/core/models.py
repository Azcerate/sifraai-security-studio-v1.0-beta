from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Any, Dict, List
import uuid


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


@dataclass
class Project:
    name: str
    client: str = ""
    mode: str = "Safe Mode"
    authorized: bool = False
    id: str = field(default_factory=lambda: new_id("project"))
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    scope_items: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AITarget:
    name: str
    target_type: str
    endpoint: str
    model_version: str = "unknown"
    auth_method: str = "none"
    data_sources: str = ""
    id: str = field(default_factory=lambda: new_id("target"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Asset:
    address: str
    service: str
    asset_type: str
    ai_related: bool
    risk: str
    evidence: str
    id: str = field(default_factory=lambda: new_id("asset"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    title: str
    severity: str
    category: str
    target: str
    status: str
    evidence: str
    recommendation: str
    framework_mapping: str
    confidence: int = 70
    risk_score: float = 0.0
    risk_band: str = "Info"
    human_review: str = "Needs Review"
    learning_note: str = ""
    id: str = field(default_factory=lambda: new_id("finding"))
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
