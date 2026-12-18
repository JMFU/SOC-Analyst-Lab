"""External checkpoint helper for the local JSONL audit chain.

IMPORTANT: the checkpoint must be stored in a separately protected location
(e.g. access-controlled object storage or a signed release artifact). Keeping
it beside the audit log under identical write permissions does not protect
against an administrator who can rewrite both files.
"""
from __future__ import annotations

import json
from pathlib import Path
from src.agent.audit import verify_audit_log


def create_checkpoint(audit_path, checkpoint_path):
    state = verify_audit_log(audit_path)
    payload = {
        "format_version": 1,
        "records": state["records"],
        "last_hash": state["last_hash"],
    }
    target = Path(checkpoint_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Refuse silent overwrite: each checkpoint should be deliberately versioned.
    if target.exists():
        raise FileExistsError(f"checkpoint already exists: {target}")
    target.write_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    return payload


def verify_checkpoint(audit_path, checkpoint_path):
    checkpoint = json.loads(Path(checkpoint_path).read_text(encoding="utf-8"))
    if not isinstance(checkpoint, dict):
        raise ValueError("checkpoint must be a JSON object")
    if checkpoint.get("format_version") != 1:
        raise ValueError("unsupported checkpoint format")
    state = verify_audit_log(audit_path)
    if state["records"] != checkpoint.get("records"):
        raise ValueError("audit checkpoint record count mismatch")
    if state["last_hash"] != checkpoint.get("last_hash"):
        raise ValueError("audit checkpoint hash mismatch")
    return {"valid": True, **state}
