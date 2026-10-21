"""Tests for the dashboard API and the evidence summary layer.

These tests sit alongside the existing engine tests and are run by the same
``python -m pytest`` command. Nothing here modifies or relaxes an existing
test: the engine's own suite still has to pass unchanged.

WHAT IS COVERED AND WHY
-----------------------
    Health endpoint          It is wired to Docker HEALTHCHECK and the
                             Kubernetes liveness/readiness probes. If its
                             contract changes, containers start failing in
                             ways that are hard to debug from the outside.
    Evidence loading         The dashboard must read real evidence files and
                             must fall back to the committed record when a
                             runtime directory is empty.
    Summary arithmetic       Every KPI on the dashboard comes from these
                             numbers. They are checked against the engine's
                             own output rather than against hard-coded values.
    Damaged evidence         A tampered record must be REJECTED, not silently
                             displayed. This is the integrity property the
                             whole project is about.
    Hash-chain verification  Confirms the chain is actually verified on load.
    Full 54-case campaign    Confirms the web layer did not disturb the
                             engine: the original campaign still completes.
    Run concurrency          Two simultaneous runs must not both start.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from .campaign_builder import CampaignRunner, build_default_campaign
from .evidence_report import EvidenceStore
from .web.app import create_app
from .web.evidence_service import (
    CAPSTONE_EVIDENCE_DIR,
    CampaignService,
    EvidenceCorruptError,
    EvidenceUnavailableError,
    _CampaignRunLock,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def evidence_dir(tmp_path: Path) -> Path:
    """An empty, isolated evidence directory for one test."""
    directory = tmp_path / "evidence"
    directory.mkdir()
    return directory


@pytest.fixture
def populated_evidence_dir(tmp_path: Path) -> Path:
    """An evidence directory containing a complete, freshly executed campaign.

    The campaign is executed for real rather than copied from a fixture, so
    these tests always run against evidence the current engine produces.
    """
    directory = tmp_path / "evidence"
    directory.mkdir()
    runner = CampaignRunner(
        cases=build_default_campaign(),
        output_dir=directory,
        code_version="pytest",
    )
    summary = runner.run()
    runner.write_reports(summary)
    return directory


@pytest.fixture
def client(populated_evidence_dir: Path):
    """A Flask test client backed by real campaign evidence."""
    app = create_app(evidence_dir=populated_evidence_dir)
    app.config["TESTING"] = True
    return app.test_client()


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------


def test_health_reports_ok_with_evidence(client) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200

    payload = response.get_json()
    assert payload["status"] == "ok"
    assert payload["evidence"] == "available"
    assert payload["simulation_only"] is True
    assert payload["evidence_detail"]["chain_verified"] is True


def test_health_is_ok_even_without_evidence(evidence_dir: Path) -> None:
    """A fresh container with an empty volume is healthy, not failing.

    This matters operationally: if "no evidence yet" returned 503, the
    Kubernetes liveness probe would restart the pod in a loop and no one could
    ever press the Run button to create the evidence.
    """
    app = create_app(evidence_dir=evidence_dir)
    response = app.test_client().get("/api/health")

    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_health_reports_corrupt_evidence(evidence_dir: Path) -> None:
    """A damaged chain is reported as corrupt rather than as available."""
    (evidence_dir / "evidence.jsonl").write_text(
        '{"not": "a valid evidence record"}\n', encoding="utf-8"
    )
    app = create_app(evidence_dir=evidence_dir)

    payload = app.test_client().get("/api/health").get_json()
    assert payload["evidence"] == "corrupt"


# ---------------------------------------------------------------------------
# Evidence loading and fallback
# ---------------------------------------------------------------------------


def test_service_loads_runtime_evidence(populated_evidence_dir: Path) -> None:
    snapshot = CampaignService(populated_evidence_dir).load_snapshot()

    assert snapshot.source == "runtime"
    assert snapshot.completed_cases == 54
    assert snapshot.chain_verified is True


def test_service_falls_back_to_committed_capstone(evidence_dir: Path) -> None:
    """An empty runtime directory falls back to the released record.

    This is what a freshly started container does before anyone runs a
    campaign, so the dashboard still shows real evidence instead of an error.
    """
    if not (CAPSTONE_EVIDENCE_DIR / "evidence.jsonl").exists():
        pytest.skip("Committed capstone evidence is not present in this checkout.")

    snapshot = CampaignService(evidence_dir).load_snapshot()

    assert snapshot.source == "committed-capstone"
    assert snapshot.completed_cases == 54


def test_missing_evidence_raises_unavailable(tmp_path: Path, monkeypatch) -> None:
    """With no runtime AND no committed evidence, the error is explicit."""
    empty = tmp_path / "nothing"
    empty.mkdir()
    # Point the committed-capstone fallback at an empty directory too.
    monkeypatch.setattr(
        "bms_security_lab.web.evidence_service.CAPSTONE_EVIDENCE_DIR",
        tmp_path / "also-nothing",
    )

    with pytest.raises(EvidenceUnavailableError):
        CampaignService(empty).load_snapshot()


# ---------------------------------------------------------------------------
# Summary arithmetic
# ---------------------------------------------------------------------------


def test_summary_matches_engine_output(populated_evidence_dir: Path) -> None:
    """The dashboard's numbers must equal what the engine itself reports.

    This is the most important test in this file. The dashboard is only
    trustworthy if its KPIs are the engine's own results, so the two are
    compared directly instead of against hard-coded expectations.
    """
    runner = CampaignRunner(
        cases=build_default_campaign(),
        output_dir=populated_evidence_dir,
        code_version="pytest",
    )
    engine_summary = runner.run()  # Resumes; does not re-execute.

    snapshot = CampaignService(populated_evidence_dir).load_snapshot()

    assert snapshot.completed_cases == engine_summary.completed_cases
    assert snapshot.total_cases == engine_summary.total_cases
    assert snapshot.expected_matches == engine_summary.expected_matches
    assert snapshot.unexpected_results == engine_summary.unexpected_results
    assert snapshot.error_cases == engine_summary.error_cases
    assert snapshot.open_findings == engine_summary.open_findings
    assert snapshot.closed_findings == engine_summary.closed_findings
    assert snapshot.campaign_digest == engine_summary.campaign_digest


def test_summary_endpoint_shape(client) -> None:
    payload = client.get("/api/summary").get_json()

    for key in (
        "campaign_id",
        "campaign_digest",
        "total_cases",
        "completed_cases",
        "expected_matches",
        "unexpected_results",
        "error_cases",
        "open_findings",
        "closed_findings",
        "chain_verified",
        "categories",
        "findings",
        "crypto_controls",
    ):
        assert key in payload, f"/api/summary is missing {key}"

    # /api/summary stays small on purpose; records belong to /api/evidence.
    assert "records" not in payload


def test_category_counts_sum_to_total(client) -> None:
    payload = client.get("/api/summary").get_json()
    total = sum(category["total"] for category in payload["categories"])
    assert total == payload["completed_cases"]


def test_status_counts_sum_to_total(client) -> None:
    payload = client.get("/api/summary").get_json()
    assert sum(payload["status_counts"].values()) == payload["completed_cases"]


def test_expected_fail_counts_as_expectation_met(client) -> None:
    """A test designed to FAIL that fails is a matched expectation.

    SENS-006 deliberately demonstrates a vulnerable baseline. If the dashboard
    counted it as an unexpected result, every campaign would look broken.
    """
    records = client.get("/api/evidence").get_json()["records"]
    sens_006 = next(r for r in records if r["test_id"] == "SENS-006")

    assert sens_006["status"] == "FAIL"
    assert sens_006["expected_result"] == "FAIL"
    assert sens_006["expectation_met"] is True


def test_isolated_error_case_is_recorded(client) -> None:
    """The deliberate ERROR case must be isolated, not fatal to the campaign."""
    payload = client.get("/api/evidence").get_json()

    assert payload["error_cases"] == 1
    assert payload["completed_cases"] == 54

    errors = [r for r in payload["records"] if r["status"] == "ERROR"]
    assert len(errors) == 1
    assert errors[0]["expectation_met"] is True


# ---------------------------------------------------------------------------
# Findings lifecycle
# ---------------------------------------------------------------------------


def test_finding_is_opened_and_closed_by_retest(client) -> None:
    findings = client.get("/api/summary").get_json()["findings"]

    assert len(findings) == 1
    finding = findings[0]

    assert finding["status"] == "CLOSED"
    assert finding["opened_by_test_id"] == "SENS-006"
    assert finding["retest_test_id"] == "RETEST-SENS-006"
    # Both ends of the lifecycle must point at real evidence records.
    assert len(finding["opened_evidence_hash"]) == 64
    assert len(finding["retest_evidence_hash"]) == 64


# ---------------------------------------------------------------------------
# Evidence integrity
# ---------------------------------------------------------------------------


def test_tampered_record_breaks_the_chain(populated_evidence_dir: Path) -> None:
    """Editing a result must be detected. This is the core security property.

    A FAIL is rewritten to PASS, exactly as someone hiding a failed security
    test would do. The record's stored hash no longer matches its contents, so
    loading must raise rather than quietly serving the altered result.
    """
    jsonl = populated_evidence_dir / "evidence.jsonl"
    lines = jsonl.read_text(encoding="utf-8").splitlines()

    for index, line in enumerate(lines):
        record = json.loads(line)
        if record["status"] == "FAIL":
            record["status"] = "PASS"  # The tamper.
            lines[index] = json.dumps(record, sort_keys=True)
            break
    else:
        pytest.fail("No FAIL record found to tamper with.")

    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(EvidenceCorruptError):
        CampaignService(populated_evidence_dir).load_snapshot()


def test_truncated_chain_is_detected(populated_evidence_dir: Path) -> None:
    """Deleting a record from the middle must break the previous-hash links."""
    jsonl = populated_evidence_dir / "evidence.jsonl"
    lines = jsonl.read_text(encoding="utf-8").splitlines()
    del lines[10]  # Remove a record from the middle of the chain.
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(EvidenceCorruptError):
        CampaignService(populated_evidence_dir).load_snapshot()


def test_corrupt_evidence_returns_409(populated_evidence_dir: Path) -> None:
    """The API surfaces a broken chain as a clear client-visible error."""
    jsonl = populated_evidence_dir / "evidence.jsonl"
    lines = jsonl.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["observed_result"] = "altered after the fact"
    lines[0] = json.dumps(record, sort_keys=True)
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")

    app = create_app(evidence_dir=populated_evidence_dir)
    response = app.test_client().get("/api/summary")

    assert response.status_code == 409
    assert response.get_json()["error"] == "evidence_corrupt"


def test_chain_verifies_on_untouched_evidence(populated_evidence_dir: Path) -> None:
    store = EvidenceStore(populated_evidence_dir / "evidence.jsonl")

    assert store.verify_chain() is True
    assert len(store.records) == 54
    assert store.records[0].previous_record_hash == "GENESIS"


# ---------------------------------------------------------------------------
# Campaign completeness - the engine must be undisturbed
# ---------------------------------------------------------------------------


def test_original_campaign_still_completes_54_cases(tmp_path: Path) -> None:
    """The web layer must not have changed engine behaviour."""
    runner = CampaignRunner(
        cases=build_default_campaign(),
        output_dir=tmp_path / "runs",
        code_version="pytest-regression",
    )
    summary = runner.run()

    assert summary.total_cases == 54
    assert summary.completed_cases == 54
    assert summary.newly_executed == 54
    assert summary.expected_matches == 54
    assert summary.unexpected_results == 0
    assert summary.error_cases == 1
    assert summary.open_findings == 0
    assert summary.closed_findings == 1


# ---------------------------------------------------------------------------
# Download endpoint
# ---------------------------------------------------------------------------


def test_download_serves_valid_json(client) -> None:
    response = client.get("/api/evidence/download")

    assert response.status_code == 200
    assert "attachment" in response.headers["Content-Disposition"]

    payload = json.loads(response.data)
    assert payload["record_count"] == 54
    assert len(payload["records"]) == 54


def test_download_404s_without_evidence(tmp_path: Path, monkeypatch) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(
        "bms_security_lab.web.evidence_service.CAPSTONE_EVIDENCE_DIR",
        tmp_path / "no-capstone",
    )

    app = create_app(evidence_dir=empty)
    response = app.test_client().get("/api/evidence/download")

    assert response.status_code == 404
    assert response.get_json()["error"] == "evidence_unavailable"


# ---------------------------------------------------------------------------
# Run endpoint and concurrency
# ---------------------------------------------------------------------------


def test_run_refuses_to_overwrite_committed_capstone() -> None:
    """The released evidence record must never be overwritten by a run."""
    service = CampaignService(CAPSTONE_EVIDENCE_DIR)
    result = service.run_campaign()

    assert result["started"] is False
    assert result["reason"] == "refused"


def test_second_concurrent_run_is_refused(evidence_dir: Path) -> None:
    """Two simultaneous runs must not both start.

    Concurrent runs append to the same evidence.jsonl and would interleave,
    breaking the hash chain. Holding the file lock simulates a run in progress
    in another Gunicorn worker or container.
    """
    service = CampaignService(evidence_dir)

    held = _CampaignRunLock(evidence_dir / "campaign.lock")
    assert held.acquire() is True
    try:
        result = service.run_campaign()
        assert result["started"] is False
        assert result["reason"] == "already_running"
    finally:
        held.release()


def test_run_endpoint_returns_409_when_already_running(evidence_dir: Path) -> None:
    app = create_app(evidence_dir=evidence_dir)

    held = _CampaignRunLock(evidence_dir / "campaign.lock")
    assert held.acquire() is True
    try:
        response = app.test_client().post("/api/run")
        assert response.status_code == 409
        assert response.get_json()["error"] == "already_running"
    finally:
        held.release()


def test_file_lock_is_exclusive_across_instances(evidence_dir: Path) -> None:
    """Two lock objects on one path behave like two processes would."""
    first = _CampaignRunLock(evidence_dir / "campaign.lock")
    second = _CampaignRunLock(evidence_dir / "campaign.lock")

    assert first.acquire() is True
    assert second.acquire() is False  # Correctly refused.

    first.release()
    assert second.acquire() is True  # Available once released.
    second.release()


def test_stale_lock_is_reclaimed(evidence_dir: Path) -> None:
    """A lock left by a killed process must not block runs forever."""
    lock_path = evidence_dir / "campaign.lock"
    # Write a lock whose timestamp is far older than the stale threshold.
    lock_path.write_text(json.dumps({"pid": 999999, "epoch": 0}), encoding="utf-8")

    lock = _CampaignRunLock(lock_path, stale_after_s=1)
    assert lock.acquire() is True  # Reclaimed rather than blocked.
    lock.release()


def test_run_releases_lock_on_completion(evidence_dir: Path) -> None:
    """After a run finishes, the next run must be able to start."""
    service = CampaignService(evidence_dir)

    first = service.run_campaign()
    assert first["started"] is True
    assert first["exit_code"] == 0

    # The lock file must be gone, not left behind.
    assert not (evidence_dir / "campaign.lock").exists()

    second = service.run_campaign()
    assert second["started"] is True


def test_run_produces_verifiable_evidence(evidence_dir: Path) -> None:
    """A run triggered through the service yields a complete, valid chain."""
    service = CampaignService(evidence_dir)
    result = service.run_campaign()
    assert result["exit_code"] == 0

    snapshot = service.load_snapshot()
    assert snapshot.source == "runtime"
    assert snapshot.completed_cases == 54
    assert snapshot.chain_verified is True


# ---------------------------------------------------------------------------
# Dashboard page and HTTP hygiene
# ---------------------------------------------------------------------------


def test_dashboard_page_renders(client) -> None:
    response = client.get("/")

    assert response.status_code == 200
    body = response.data.decode("utf-8")
    # The simulation disclosure must be present in the served HTML.
    assert "synthetic data only" in body
    assert "Simulation" in body


def test_security_headers_present(client) -> None:
    headers = client.get("/").headers

    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in headers
    # The CSP must not permit inline script, which would defeat its purpose.
    assert "'unsafe-inline'" not in headers["Content-Security-Policy"]


def test_unknown_api_route_returns_json_404(client) -> None:
    response = client.get("/api/does-not-exist")

    assert response.status_code == 404
    assert response.get_json()["error"] == "not_found"
