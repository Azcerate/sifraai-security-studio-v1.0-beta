import json
from .security import PUBLIC_VENDOR, ensure_export_path, redact_secrets, utc_now


def export_evidence_bundle(project, findings, assets, path: str) -> str:
    bundle = {
        "generated_at": utc_now(),
        "generated_by": PUBLIC_VENDOR,
        "project": project,
        "assets": assets,
        "findings": findings,
        "rules": "Authorized testing only. Secrets redacted. Human review required before client delivery.",
    }
    out = ensure_export_path(path, ".json")
    out.write_text(redact_secrets(json.dumps(bundle, indent=2, ensure_ascii=False)), encoding="utf-8")
    return str(out)
