"""Local append-only JSONL audit chain with tamper-evident SHA-256 links."""
from pathlib import Path
from hashlib import sha256
import json
from .review import canonical_json

class AuditIntegrityError(ValueError):
    pass

def _record_hash(record):
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return sha256(canonical_json(body).encode("utf-8")).hexdigest()

def verify_audit_log(path):
    path = Path(path)
    if not path.exists():
        return {"valid": True, "records": 0, "last_hash": "0" * 64}
    previous, count = "0" * 64, 0
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                raise AuditIntegrityError(f"línea vacía en registro {line_number}")
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditIntegrityError(f"JSON inválido en línea {line_number}") from exc
            if not isinstance(record, dict):
                raise AuditIntegrityError(f"registro debe ser un objeto en línea {line_number}")
            if not isinstance(record.get("event"), dict) or not record["event"]:
                raise AuditIntegrityError(f"evento inválido en línea {line_number}")
            if record.get("sequence") != count + 1:
                raise AuditIntegrityError(f"secuencia inválida en línea {line_number}")
            if record.get("previous_hash") != previous:
                raise AuditIntegrityError(f"previous_hash inválido en línea {line_number}")
            expected = _record_hash(record)
            if record.get("record_hash") != expected:
                raise AuditIntegrityError(f"hash inválido en línea {line_number}")
            previous, count = expected, count + 1
    return {"valid": True, "records": count, "last_hash": previous}

def read_audit_events(path):
    """Return verified event payloads in append order."""
    verify_audit_log(path)
    path = Path(path)
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as stream:
        return [json.loads(line)["event"] for line in stream if line.strip()]

def append_audit_event(path, event):
    if not isinstance(event, dict) or not event:
        raise ValueError("event debe ser un diccionario no vacío")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    state = verify_audit_log(path)
    record = {"sequence": state["records"] + 1, "previous_hash": state["last_hash"], "event": event}
    record["record_hash"] = _record_hash(record)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(canonical_json(record) + "\n")
        stream.flush()
    return record
