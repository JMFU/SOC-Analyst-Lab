from __future__ import annotations

def health_check() -> dict[str, str]:
    """Small import/runtime check used by the Etapa 0 smoke test."""
    return {"status": "ok", "component": "detection"}
