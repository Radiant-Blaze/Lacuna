from lacuna.model.bundle import LoadedBundle
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    FindingCategory,
    FindingDraft,
    Severity,
    TrustEffect,
)


def analyze_integrity(bundle: LoadedBundle) -> tuple[FindingDraft, ...]:
    drafts = []
    for issue in bundle.integrity_errors:
        source_id = issue.source_id or "bundle"
        evidence = (
            EvidenceRef(
                "integrity",
                issue.source_id,
                issue.code,
                None,
                issue.message,
                issue.actual[:300] if issue.actual else None,
            ),
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-014",
                "Bundle integrity verification failed",
                FindingCategory.INTEGRITY,
                Severity.CRITICAL,
                Confidence.HIGH,
                f"{source_id} failed integrity verification: {issue.code}.",
                "An unverified source cannot support conclusions.",
                evidence,
                {
                    "issue": issue.code,
                    "expected": issue.expected or "",
                    "actual": issue.actual or "",
                    "path": source_id,
                },
                (
                    "Transfer corruption.",
                    "Partial copy or wrong manifest.",
                    "Deliberate modification.",
                ),
                ("Re-collect and compare hashes.", "Do not rely on the unverified source."),
                (),
                (),
                (issue.source_id,) if issue.source_id else (),
                (
                    "process_execution",
                    "powershell_execution",
                    "logon_activity",
                    "service_installation",
                    "log_integrity",
                    "file_creation",
                ),
                TrustEffect.UNAVAILABLE,
                f"{source_id}:integrity:{issue.code}",
            )
        )
    return tuple(drafts)
