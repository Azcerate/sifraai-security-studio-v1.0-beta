import socket
from urllib.parse import urlparse
from .models import Asset, Finding
from .security import MAX_SCOPE_ITEMS, valid_scope_item, sanitize_for_storage

AI_PORT_HINTS = {
    3000: "Dev AI/Web App",
    5000: "Flask/Model API",
    8000: "FastAPI/LLM API",
    8080: "HTTP API/Proxy",
    8081: "AI Service/Alt API",
    7860: "Gradio/Model UI",
    8501: "Streamlit AI App",
    11434: "Ollama Local LLM",
    6333: "Qdrant Vector DB",
    19530: "Milvus Vector DB",
    7474: "Neo4j Graph DB",
    9200: "Elasticsearch/OpenSearch",
}

COMMON_PORTS = [80, 443, 3000, 5000, 6333, 7474, 7860, 8000, 8080, 8081, 8501, 9200, 11434, 19530]


def normalize_host(value: str) -> str:
    value = value.strip()
    if not value:
        return value
    parsed = urlparse(value if "://" in value else f"//{value}")
    return parsed.hostname or value


def tcp_check(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def discover_assets(scope_items):
    assets = []
    findings = []
    for item in list(scope_items)[:MAX_SCOPE_ITEMS]:
        item = sanitize_for_storage(item, 2048)
        if not valid_scope_item(item):
            continue
        host = normalize_host(item)
        if not host:
            continue
        for port in COMMON_PORTS:
            if tcp_check(host, port):
                ai_related = port in AI_PORT_HINTS
                service = AI_PORT_HINTS.get(port, "Open TCP Service")
                risk = "Medium" if ai_related else "Low"
                evidence = f"TCP connection succeeded to {host}:{port}."
                assets.append(Asset(address=f"{host}:{port}", service=service, asset_type="AI/Infra" if ai_related else "Infrastructure", ai_related=ai_related, risk=risk, evidence=evidence))
                if ai_related:
                    findings.append(Finding(
                        title=f"AI-related service exposed: {service}", severity="Medium", category="AI Infrastructure", target=f"{host}:{port}", status="Observed", evidence=evidence,
                        recommendation="Verify authentication, network exposure, logging, and rate limiting. Restrict access if not intended to be public.",
                        framework_mapping="OWASP LLM10 / MITRE ATLAS / NIST AI RMF Govern-Map-Measure",
                        confidence=75,
                        learning_note="AI infrastructure often fails because model endpoints, vector databases, or development UIs are exposed like normal web apps but carry higher data and model-risk impact."
                    ))
    return assets, findings
