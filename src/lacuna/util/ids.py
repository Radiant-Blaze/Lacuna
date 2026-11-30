import hashlib


def stable_id(*parts: str) -> str:
    payload = "\x1f".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def event_uid(source_id: str, record_uid: str) -> str:
    return stable_id(source_id, record_uid)


def artifact_id(source_id: str, kind: str, path_or_name: str) -> str:
    return stable_id(source_id, kind, path_or_name)
