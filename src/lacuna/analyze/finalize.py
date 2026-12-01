import hashlib
from datetime import UTC, datetime

from lacuna.errors import AnalysisError
from lacuna.model.findings import Confidence, Finding, FindingDraft, Severity


def finding_instance_id(finding_id: str, dedupe_key: str) -> str:
    payload = f"{finding_id}\x1f{dedupe_key}".encode()
    return f"{finding_id}:{hashlib.sha256(payload).hexdigest()[:12]}"


def _severity_rank(value: Severity) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[value.value]


def _confidence_rank(value: Confidence) -> int:
    return {"high": 2, "medium": 1, "low": 0}[value.value]


def finalize_findings(drafts: tuple[FindingDraft, ...], max_per_type: int) -> tuple[Finding, ...]:
    merged: dict[tuple[str, str], FindingDraft] = {}
    for draft in drafts:
        if not draft.evidence:
            raise AnalysisError(f"finding draft has no evidence: {draft.finding_id}")
        key = (draft.finding_id, draft.dedupe_key)
        current = merged.get(key)
        if current is None:
            merged[key] = draft
            continue
        evidence = tuple(dict.fromkeys(current.evidence + draft.evidence))
        severity = (
            draft.severity
            if _severity_rank(draft.severity) > _severity_rank(current.severity)
            else current.severity
        )
        confidence = (
            draft.confidence
            if _confidence_rank(draft.confidence) > _confidence_rank(current.confidence)
            else current.confidence
        )
        merged[key] = FindingDraft(
            current.finding_id,
            current.title,
            current.category,
            severity,
            confidence,
            current.summary,
            current.why_it_matters,
            evidence,
            dict(current.facts),
            tuple(sorted(set(current.alternatives + draft.alternatives))),
            tuple(sorted(set(current.recommendations + draft.recommendations))),
            tuple(sorted(set(current.attack + draft.attack))),
            tuple(sorted(set(current.references + draft.references))),
            tuple(sorted(set(current.affected_sources + draft.affected_sources))),
            tuple(sorted(set(current.affected_capabilities + draft.affected_capabilities))),
            current.trust_effect,
            current.dedupe_key,
        )
    by_type: dict[str, list[tuple[str, FindingDraft]]] = {}
    for (finding_id, dedupe_key), draft in merged.items():
        by_type.setdefault(finding_id, []).append((dedupe_key, draft))
    kept: list[Finding] = []
    for finding_id in sorted(by_type):
        candidates = by_type[finding_id]
        candidates.sort(
            key=lambda item: (
                -_severity_rank(item[1].severity),
                -_confidence_rank(item[1].confidence),
                min(
                    (ref.timestamp_utc for ref in item[1].evidence if ref.timestamp_utc),
                    default=datetime.max.replace(tzinfo=None),
                ).isoformat(),
                finding_instance_id(item[1].finding_id, item[1].dedupe_key),
            )
        )
        for dedupe_key, draft in candidates[:max_per_type]:
            times = tuple(
                ref.timestamp_utc for ref in draft.evidence if ref.timestamp_utc is not None
            )
            earliest = min(times) if times else None
            kept.append(
                Finding(
                    **{
                        field: getattr(draft, field)
                        for field in (
                            "finding_id",
                            "title",
                            "category",
                            "severity",
                            "confidence",
                            "summary",
                            "why_it_matters",
                            "evidence",
                            "facts",
                            "alternatives",
                            "recommendations",
                            "attack",
                            "references",
                            "affected_sources",
                            "affected_capabilities",
                            "trust_effect",
                            "dedupe_key",
                        )
                    },
                    instance_id=finding_instance_id(draft.finding_id, dedupe_key),
                    earliest_evidence_utc=earliest,
                )
            )
    kept.sort(
        key=lambda finding: (
            -_severity_rank(finding.severity),
            -_confidence_rank(finding.confidence),
            finding.finding_id,
            finding.earliest_evidence_utc or datetime.max.replace(tzinfo=UTC),
            finding.instance_id,
        )
    )
    return tuple(kept[:500])
