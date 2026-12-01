from datetime import timedelta
from pathlib import Path

import pytest
from fixtures.analyze.scenarios import NOW, finding_scenario, malformed_source_scenario
from fixtures.builders import BundleBuilder, make_event

from lacuna.analyze.base import AnalysisOptions
from lacuna.analyze.engine import analyze_bundle
from lacuna.ingest.orchestrator import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits

EXPECTED = {
    "LAC-EV-001": ("critical", "high"),
    "LAC-EV-002": ("high", "high"),
    "LAC-EV-003": ("medium", "medium"),
    "LAC-EV-004": ("medium", "medium"),
    "LAC-EV-005": ("medium", "medium"),
    "LAC-EV-006": ("medium", "high"),
    "LAC-EV-007": ("high", "medium"),
    "LAC-EV-008": ("medium", "medium"),
    "LAC-EV-009": ("high", "high"),
    "LAC-EV-010": ("medium", "medium"),
    "LAC-EV-011": ("high", "high"),
    "LAC-EV-012": ("medium", "high"),
    "LAC-EV-013": ("high", "high"),
    "LAC-EV-014": ("critical", "high"),
    "LAC-EV-015": ("high", "high"),
}


def analyze(path: Path, *, allow_unverified: bool = False):
    bundle = load_bundle(path, allow_unverified=allow_unverified)
    ingested = ingest_bundle(bundle, limits=Limits())
    return analyze_bundle(
        bundle,
        ingested,
        options=AnalysisOptions(now_utc=NOW),
    )


@pytest.mark.parametrize("finding_id", tuple(EXPECTED))
def test_finding_positive_scenario_has_expected_contract(
    tmp_path: Path, finding_id: str
) -> None:
    path = finding_scenario(tmp_path / finding_id, finding_id)
    report = analyze(path, allow_unverified=finding_id == "LAC-EV-014")
    findings = [item for item in report.findings if item.finding_id == finding_id]

    assert findings, f"scenario failed to produce {finding_id}"
    assert all(
        (item.severity.value, item.confidence.value) == EXPECTED[finding_id]
        for item in findings
    )
    for item in findings:
        assert item.evidence
        assert all(ref.ref and len(ref.excerpt or "") <= 300 for ref in item.evidence)
        assert item.summary.strip()
        assert item.why_it_matters.strip()
        assert item.alternatives
        assert item.recommendations
        assert not any(
            forbidden in item.summary.casefold()
            for forbidden in ("compromised", "attacker", "breach", "proves")
        )
    if finding_id == "LAC-EV-001":
        assessment = next(item for item in report.sources if item.source_id == "evtx-security")
        assert assessment.reasons == ("clear_event:1102",)
    if finding_id == "LAC-EV-003":
        assessment = next(item for item in report.sources if item.source_id == "evtx-security")
        assert "service_interruption" in assessment.reasons
    repeated = analyze(path, allow_unverified=finding_id == "LAC-EV-014")
    assert [item.instance_id for item in report.findings] == [
        item.instance_id for item in repeated.findings
    ]


def test_system_event_104_source_reason_matches_evidence(tmp_path: Path) -> None:
    builder = BundleBuilder(
        tmp_path / "system-clear",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    builder.add_evtx(
        "evtx-system",
        "System",
        [
            make_event(
                NOW - timedelta(hours=12),
                104,
                "System",
                fields={"Channel": "System"},
            )
        ],
    )
    report = analyze(builder.write())

    assessment = next(item for item in report.sources if item.source_id == "evtx-system")
    assert assessment.state == "suppressed"
    assert assessment.reasons == ("clear_event:104",)


@pytest.mark.parametrize("finding_id", tuple(EXPECTED))
def test_clean_counter_scenario_does_not_produce_finding(
    tmp_path: Path, finding_id: str
) -> None:
    path = finding_scenario(tmp_path / f"clean-{finding_id}", finding_id, negative=True)
    report = analyze(path)
    assert finding_id not in {item.finding_id for item in report.findings}


def test_malformed_primary_source_is_indeterminate_for_other_findings(tmp_path: Path) -> None:
    report = analyze(malformed_source_scenario(tmp_path / "malformed"))
    found = {item.finding_id for item in report.findings}
    assert found == {"LAC-EV-013"}
    assert all(item.evidence for item in report.findings)


def test_security_clear_suppresses_retention_and_process_absence(
    tmp_path: Path,
) -> None:
    path = finding_scenario(tmp_path / "security-clear", "LAC-EV-001")
    report = analyze(path)
    assert "LAC-EV-001" in {item.finding_id for item in report.findings}
    assert not any(
        item.finding_id == "LAC-EV-005" and "evtx-security" in item.affected_sources
        for item in report.findings
    )
    proc = next(item for item in report.expectations if item.id == "EXP-PROC-4688")
    assert proc.status == "indeterminate"
    assert proc.reason == "source_suppressed"


@pytest.mark.parametrize(
    ("finding_id", "expectation_id"),
    [
        ("LAC-EV-007", "EXP-PROC-4688"),
        ("LAC-EV-008", "EXP-PS-4104-WINPS"),
    ],
)
def test_suppressed_expected_source_is_indeterminate(
    tmp_path: Path, finding_id: str, expectation_id: str
) -> None:
    path = finding_scenario(tmp_path / f"suppressed-{finding_id}", finding_id, suppressed=True)
    report = analyze(path)
    expectation = next(item for item in report.expectations if item.id == expectation_id)
    assert expectation.status == "indeterminate"
    assert expectation.reason == "source_suppressed"
    assert finding_id not in {item.finding_id for item in report.findings}
