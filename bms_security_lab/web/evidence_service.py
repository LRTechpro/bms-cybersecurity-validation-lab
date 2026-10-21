"""Read campaign evidence and turn it into dashboard-ready summaries.

WHY THIS FILE EXISTS
--------------------
The validation engine (``campaign_builder.py``) writes three artifacts when a
campaign finishes:

    evidence.jsonl          one hash-chained record per test case
    campaign_evidence.json  the same records plus the campaign digest
    campaign_report.md      a human-readable summary

The dashboard must show *those real numbers*. It must never invent statistics.
So every value this module returns is either read straight out of the evidence
files or computed by counting those records. If the evidence is missing, this
module says so plainly rather than guessing.

EVIDENCE DIRECTORY RESOLUTION
-----------------------------
There are two evidence directories in this project and they serve different
purposes:

    bms_security_lab/evidence/capstone/  The committed, released record.
                                         READ-ONLY. Never overwritten.
    bms_security_lab/evidence/runs/      Runtime output. Gitignored.
                                         This is where new runs are written.

The service reads from the runtime directory. If the runtime directory has no
evidence yet (for example, a fresh container on first start), it falls back to
*reading* the committed capstone evidence so the dashboard still has something
real to display. The fallback is read-only and is reported to the caller via
``EvidenceSnapshot.source`` so the UI can label it honestly.

In Docker the runtime directory is a mounted volume, set with the
``BMS_EVIDENCE_DIR`` environment variable, so evidence survives container
restarts.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..evidence_report import EvidenceRecord, EvidenceStore

# The campaign is defined as 54 cases in build_default_campaign(). The
# dashboard shows "x of 54", so we import the real campaign to count it rather
# than hard-coding the number, which would drift if cases were ever added.
from ..campaign_builder import build_default_campaign

# Repository root: .../bms_security_lab/web/evidence_service.py -> up 3 levels
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# The committed, released evidence. Treated as read-only at all times.
CAPSTONE_EVIDENCE_DIR = PROJECT_ROOT / "bms_security_lab" / "evidence" / "capstone"

# Default runtime directory when BMS_EVIDENCE_DIR is not set.
DEFAULT_RUNTIME_EVIDENCE_DIR = PROJECT_ROOT / "bms_security_lab" / "evidence" / "runs"


def resolve_evidence_dir() -> Path:
    """Return the directory the app reads and writes runtime evidence in.

    Set ``BMS_EVIDENCE_DIR`` to point this at a mounted Docker volume or a
    Kubernetes persistent volume. Otherwise the gitignored ``runs`` directory
    is used so a local run never disturbs the committed capstone evidence.
    """
    configured = os.environ.get("BMS_EVIDENCE_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return DEFAULT_RUNTIME_EVIDENCE_DIR


class EvidenceUnavailableError(RuntimeError):
    """Raised when no readable evidence exists in any known location."""


class EvidenceCorruptError(RuntimeError):
    """Raised when evidence exists but fails hash-chain verification.

    This is a security-relevant condition, not a cosmetic one. A broken chain
    means a record was altered, truncated, or reordered after it was written,
    so the dashboard refuses to present the data as trustworthy.
    """


@dataclass(frozen=True)
class CategorySummary:
    """Per-category rollup shown in the 'Results by category' panel."""

    category: str
    total: int
    passed: int
    failed: int
    errored: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "errored": self.errored,
        }


@dataclass(frozen=True)
class FindingSummary:
    """One security finding and the state of its remediation lifecycle.

    The engine's FindingRegistry builds these during a run. Because the
    dashboard reads evidence files rather than holding a live runner in
    memory, this module reconstructs the same lifecycle from the evidence:
    a FAIL record carrying a ``root_cause_key`` opens a finding, and a later
    PASS record carrying the matching ``retest_root_cause`` closes it.
    """

    finding_id: str
    root_cause_key: str
    title: str
    status: str
    requirement_id: str
    opened_by_test_id: str
    opened_evidence_hash: str
    retest_test_id: str | None = None
    retest_evidence_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "root_cause_key": self.root_cause_key,
            "title": self.title,
            "status": self.status,
            "requirement_id": self.requirement_id,
            "opened_by_test_id": self.opened_by_test_id,
            "opened_evidence_hash": self.opened_evidence_hash,
            "retest_test_id": self.retest_test_id,
            "retest_evidence_hash": self.retest_evidence_hash,
        }


@dataclass(frozen=True)
class EvidenceSnapshot:
    """Everything the dashboard needs from one campaign, already computed."""

    campaign_id: str
    campaign_digest: str
    total_cases: int
    completed_cases: int
    expected_matches: int
    unexpected_results: int
    error_cases: int
    open_findings: int
    closed_findings: int
    chain_verified: bool
    code_version: str
    environment: str
    source: str  # "runtime" or "committed-capstone"
    source_path: str
    generated_at: str
    status_counts: dict[str, int] = field(default_factory=dict)
    categories: tuple[CategorySummary, ...] = ()
    findings: tuple[FindingSummary, ...] = ()
    records: tuple[dict[str, Any], ...] = ()

    def summary_dict(self) -> dict[str, Any]:
        """Return the summary WITHOUT the full record list.

        ``/api/summary`` uses this so a dashboard poll stays small; the full
        records are served separately by ``/api/evidence``.
        """
        return {
            "campaign_id": self.campaign_id,
            "campaign_digest": self.campaign_digest,
            "total_cases": self.total_cases,
            "completed_cases": self.completed_cases,
            "expected_matches": self.expected_matches,
            "unexpected_results": self.unexpected_results,
            "error_cases": self.error_cases,
            "open_findings": self.open_findings,
            "closed_findings": self.closed_findings,
            "chain_verified": self.chain_verified,
            "code_version": self.code_version,
            "environment": self.environment,
            "source": self.source,
            "source_path": self.source_path,
            "generated_at": self.generated_at,
            "status_counts": dict(self.status_counts),
            "categories": [category.to_dict() for category in self.categories],
            "findings": [finding.to_dict() for finding in self.findings],
            "crypto_controls": CRYPTOGRAPHIC_CONTROLS,
        }

    def full_dict(self) -> dict[str, Any]:
        """Return the summary plus every evidence record."""
        payload = self.summary_dict()
        payload["records"] = [dict(record) for record in self.records]
        return payload


# Static description of the cryptographic controls this project exercises.
# These are descriptions of real mechanisms implemented in the engine
# (crypto_provider.py, secure_boot.py, update_manager.py, evidence_report.py),
# written in plain language for the dashboard's non-technical readers.
CRYPTOGRAPHIC_CONTROLS: list[dict[str, str]] = [
    {
        "name": "Ed25519 firmware signature verification",
        "module": "crypto_provider.py / firmware_validator.py",
        "purpose": (
            "Confirms a firmware image was signed by a trusted key before the "
            "simulated BMS will accept it. An unsigned or wrongly signed image "
            "is rejected."
        ),
        "plain_language": (
            "Proves who built the software. Like a tamper-evident seal that "
            "only the real manufacturer can apply."
        ),
    },
    {
        "name": "SHA-256 image integrity",
        "module": "crypto_provider.py / firmware_manifest.py",
        "purpose": (
            "Recomputes the hash of a firmware image and compares it to the "
            "signed manifest value, so a single altered byte is detected."
        ),
        "plain_language": (
            "Proves the software was not changed in transit. Change one bit "
            "and the fingerprint no longer matches."
        ),
    },
    {
        "name": "Anti-rollback version enforcement",
        "module": "update_manager.py / secure_boot.py",
        "purpose": (
            "Refuses to install a correctly signed but older image, which "
            "blocks downgrade attacks that reintroduce patched defects."
        ),
        "plain_language": (
            "Stops an attacker from reinstalling an old version that still "
            "has a known security hole."
        ),
    },
    {
        "name": "Hash-chained evidence records",
        "module": "evidence_report.py",
        "purpose": (
            "Each evidence record stores the hash of the record before it, so "
            "removing, reordering, or editing any result breaks the chain and "
            "is detected on load."
        ),
        "plain_language": (
            "Makes the test results tamper-evident. You cannot quietly delete "
            "a failed test from the record."
        ),
    },
]


def _load_records_from_dir(evidence_dir: Path) -> tuple[list[EvidenceRecord], Path]:
    """Load evidence records from a directory, preferring the JSONL chain.

    The JSONL file is the authoritative chain because EvidenceStore verifies
    it on load. The JSON report is a derived artifact; it is used only when
    the JSONL file is absent.
    """
    jsonl_path = evidence_dir / "evidence.jsonl"
    json_path = evidence_dir / "campaign_evidence.json"

    if jsonl_path.exists() and jsonl_path.stat().st_size > 0:
        try:
            # EvidenceStore.__init__ calls verify_chain() and raises on failure.
            store = EvidenceStore(jsonl_path)
        except ValueError as error:
            raise EvidenceCorruptError(
                f"Evidence hash chain verification failed for {jsonl_path}."
            ) from error
        except (json.JSONDecodeError, KeyError, TypeError) as error:
            raise EvidenceCorruptError(
                f"Evidence file {jsonl_path} is not valid evidence JSONL."
            ) from error
        return store.records, jsonl_path

    if json_path.exists() and json_path.stat().st_size > 0:
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            records = [
                EvidenceRecord(
                    **{
                        **raw,
                        "architecture_control_ids": tuple(
                            raw["architecture_control_ids"]
                        ),
                        "reasons": tuple(raw["reasons"]),
                        "evidence_paths": tuple(raw["evidence_paths"]),
                    }
                )
                for raw in payload["records"]
            ]
        except (json.JSONDecodeError, KeyError, TypeError) as error:
            raise EvidenceCorruptError(
                f"Evidence file {json_path} could not be parsed as campaign evidence."
            ) from error
        return records, json_path

    raise EvidenceUnavailableError(f"No evidence files found in {evidence_dir}.")


def _verify_chain(records: list[EvidenceRecord]) -> bool:
    """Re-verify the previous-hash links and each record's own hash."""
    expected_previous = "GENESIS"
    for record in records:
        if record.previous_record_hash != expected_previous:
            return False
        if record.record_hash != record.computed_hash():
            return False
        expected_previous = record.record_hash
    return True


def _campaign_digest(records: list[EvidenceRecord]) -> str:
    """Recompute the digest the same way EvidenceStore.campaign_digest does."""
    import hashlib

    joined = "".join(record.record_hash for record in records)
    return hashlib.sha256(joined.encode("ascii")).hexdigest()


def _reconstruct_findings(records: list[EvidenceRecord]) -> list[FindingSummary]:
    """Rebuild the finding lifecycle from evidence alone.

    This mirrors CampaignRunner._restore_response_state(): a FAIL record that
    carries a root_cause_key opens a finding; a PASS record carrying the same
    key as retest_root_cause closes it. One finding per root cause, so repeat
    failures of the same cause link to the existing finding instead of
    inflating the count.
    """
    findings_by_root: dict[str, dict[str, Any]] = {}

    # Pass 1: open a finding for each distinct root cause that failed.
    for record in records:
        root_cause = record.input_data.get("root_cause_key")
        if root_cause and record.status == "FAIL":
            if root_cause not in findings_by_root:
                findings_by_root[root_cause] = {
                    "finding_id": f"FND-{len(findings_by_root) + 1:03d}",
                    "root_cause_key": str(root_cause),
                    "title": "Trusted-state update bypass in vulnerable baseline",
                    "status": "OPEN",
                    "requirement_id": record.requirement_id,
                    "opened_by_test_id": record.test_id,
                    "opened_evidence_hash": record.record_hash,
                    "retest_test_id": None,
                    "retest_evidence_hash": None,
                }

    # Pass 2: close any finding whose remediation retest passed.
    for record in records:
        retest_root = record.input_data.get("retest_root_cause")
        if retest_root and record.status == "PASS":
            finding = findings_by_root.get(str(retest_root))
            if finding is not None and finding["status"] != "CLOSED":
                finding["status"] = "CLOSED"
                finding["retest_test_id"] = record.test_id
                finding["retest_evidence_hash"] = record.record_hash

    return [FindingSummary(**data) for data in findings_by_root.values()]


def _summarize(
    records: list[EvidenceRecord],
    source: str,
    source_path: Path,
) -> EvidenceSnapshot:
    """Turn a list of evidence records into the dashboard snapshot."""
    total_cases = len(build_default_campaign())

    status_counts = Counter(record.status for record in records)

    # "Expected" means the observed status equalled the status the test was
    # designed to produce. A designed FAIL that fails is a matched expectation,
    # not a problem -- this is why the dashboard separates these two numbers.
    expected_matches = sum(
        1 for record in records if record.status == record.expected_result
    )
    unexpected_results = len(records) - expected_matches

    # Group results by the category stored in each record's input_data.
    by_category: dict[str, Counter] = {}
    for record in records:
        category = str(record.input_data.get("category", "uncategorized"))
        by_category.setdefault(category, Counter())[record.status] += 1

    categories = tuple(
        CategorySummary(
            category=name,
            total=sum(counts.values()),
            passed=counts.get("PASS", 0),
            failed=counts.get("FAIL", 0),
            errored=counts.get("ERROR", 0),
        )
        for name, counts in sorted(by_category.items())
    )

    findings = _reconstruct_findings(records)
    open_findings = sum(1 for f in findings if f.status != "CLOSED")
    closed_findings = sum(1 for f in findings if f.status == "CLOSED")

    first = records[0] if records else None

    return EvidenceSnapshot(
        campaign_id=first.campaign_id if first else "UNKNOWN",
        campaign_digest=_campaign_digest(records),
        total_cases=total_cases,
        completed_cases=len(records),
        expected_matches=expected_matches,
        unexpected_results=unexpected_results,
        error_cases=status_counts.get("ERROR", 0),
        open_findings=open_findings,
        closed_findings=closed_findings,
        chain_verified=_verify_chain(records),
        code_version=first.code_version if first else "unknown",
        environment=first.environment if first else "unknown",
        source=source,
        source_path=str(source_path),
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        status_counts=dict(status_counts),
        categories=categories,
        findings=tuple(findings),
        # Records are flattened to plain dicts here so the API layer can
        # serialize them without knowing about the dataclass.
        records=tuple(
            {
                "test_id": record.test_id,
                "category": str(record.input_data.get("category", "uncategorized")),
                "scenario": str(record.input_data.get("scenario", "")),
                "status": record.status,
                "expected_result": record.expected_result,
                "observed_result": record.observed_result,
                "reasons": list(record.reasons),
                "tara_id": record.tara_id,
                "cybersecurity_goal_id": record.cybersecurity_goal_id,
                "requirement_id": record.requirement_id,
                "architecture_control_ids": list(record.architecture_control_ids),
                "record_hash": record.record_hash,
                "previous_record_hash": record.previous_record_hash,
                "code_version": record.code_version,
                "environment": record.environment,
                "root_cause_key": record.input_data.get("root_cause_key"),
                "retest_root_cause": record.input_data.get("retest_root_cause"),
                "expectation_met": record.status == record.expected_result,
            }
            for record in records
        ),
    )


class _CampaignRunLock:
    """A cross-process lock guarding campaign execution.

    WHY A FILE LOCK AND NOT threading.Lock
    --------------------------------------
    An earlier version of this class used ``threading.Lock``. That was wrong,
    and testing caught it: Gunicorn runs the application in several separate
    worker PROCESSES, and a threading lock is only visible inside one process.
    Two requests landing on two workers both acquired their own lock and both
    launched a campaign. Because each campaign appends to the same
    ``evidence.jsonl``, interleaved appends would break the hash chain, which
    is precisely the integrity property this project exists to demonstrate.

    This lock is a file created with ``O_CREAT | O_EXCL``. That flag
    combination is atomic at the operating-system level: if the file already
    exists, the call fails rather than opening it. Exactly one caller can win,
    no matter how many processes race. It is also portable, which ``fcntl``
    (POSIX only) is not, and this project is developed on Windows and run in
    Linux containers.

    STALE LOCKS
    -----------
    If a worker is killed mid-run the lock file survives and would block every
    later run. The file records the owning PID and a timestamp, and a lock
    older than ``stale_after_s`` is treated as abandoned and reclaimed. That
    timeout is set above the campaign's own subprocess timeout so a running
    campaign is never mistaken for a dead one.

    KNOWN LIMIT
    -----------
    This guards processes that share a filesystem, which covers Gunicorn
    workers and containers sharing a volume. It is not a distributed lock: on
    a network filesystem without reliable atomic create semantics, or across
    nodes with separate volumes, it does not apply. The Kubernetes manifests
    therefore run a single replica, and k8s/README.md states that limitation
    rather than implying the lock covers it.
    """

    def __init__(self, lock_path: Path, stale_after_s: int = 600) -> None:
        self.lock_path = lock_path
        self.stale_after_s = stale_after_s
        self._fd: int | None = None

    def acquire(self) -> bool:
        """Try to take the lock. Returns False if another run holds it."""
        self._reclaim_if_stale()
        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            # O_EXCL makes this fail if the file exists. That failure IS the
            # "someone else is running" signal.
            fd = os.open(
                str(self.lock_path),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o644,
            )
        except FileExistsError:
            return False
        except OSError:
            # An unwritable evidence directory is a real problem, but refusing
            # to start a run is the safe response to it.
            return False

        payload = json.dumps(
            {
                "pid": os.getpid(),
                "acquired_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "epoch": time.time(),
            }
        ).encode("utf-8")
        os.write(fd, payload)
        self._fd = fd
        return True

    def release(self) -> None:
        """Release the lock and remove the file."""
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        self.lock_path.unlink(missing_ok=True)

    def _reclaim_if_stale(self) -> None:
        """Delete a lock file left behind by a process that died."""
        if not self.lock_path.exists():
            return
        try:
            data = json.loads(self.lock_path.read_text(encoding="utf-8"))
            age = time.time() - float(data.get("epoch", 0))
        except (json.JSONDecodeError, OSError, TypeError, ValueError):
            # An unreadable lock file is itself evidence of a crashed writer.
            age = self.stale_after_s + 1

        if age > self.stale_after_s:
            self.lock_path.unlink(missing_ok=True)


class CampaignService:
    """Load evidence and run the campaign, safely, for the web layer.

    Concurrency is the interesting part of this class. Two campaign runs
    writing the same evidence file at once would interleave their appends and
    break the hash chain, so the run endpoint must be single-flight across
    every process that can serve a request. See ``_CampaignRunLock`` for why
    that requires a file lock rather than a threading lock.

    The threading lock is still present and still useful: it stops two threads
    inside ONE worker from racing to touch the file lock. The two locks guard
    different scopes and both are needed.
    """

    def __init__(self, evidence_dir: Path | None = None) -> None:
        self.evidence_dir = Path(evidence_dir) if evidence_dir else resolve_evidence_dir()
        # Guards threads within this process.
        self._run_lock = threading.Lock()
        # Guards processes sharing this evidence directory.
        self._file_lock = _CampaignRunLock(self.evidence_dir / "campaign.lock")
        self._running = False
        self._last_run: dict[str, Any] | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def last_run(self) -> dict[str, Any] | None:
        return dict(self._last_run) if self._last_run else None

    def load_snapshot(self) -> EvidenceSnapshot:
        """Load the best available evidence.

        Order of preference:
          1. Runtime evidence in the configured evidence directory.
          2. The committed capstone evidence, read-only, as a fallback.

        A corrupt chain is raised rather than silently falling back, because
        silently showing different data than the user expects would hide a
        security-relevant failure.
        """
        try:
            records, path = _load_records_from_dir(self.evidence_dir)
            return _summarize(records, source="runtime", source_path=path)
        except EvidenceUnavailableError:
            # No runtime evidence yet. Fall back to the released record.
            pass

        try:
            records, path = _load_records_from_dir(CAPSTONE_EVIDENCE_DIR)
        except EvidenceUnavailableError as error:
            raise EvidenceUnavailableError(
                "No campaign evidence is available. Run the campaign to "
                "generate evidence, or mount an evidence volume."
            ) from error
        return _summarize(records, source="committed-capstone", source_path=path)

    def evidence_json_path(self) -> Path:
        """Return the campaign_evidence.json file the download endpoint serves."""
        runtime_json = self.evidence_dir / "campaign_evidence.json"
        if runtime_json.exists() and runtime_json.stat().st_size > 0:
            return runtime_json

        capstone_json = CAPSTONE_EVIDENCE_DIR / "campaign_evidence.json"
        if capstone_json.exists() and capstone_json.stat().st_size > 0:
            return capstone_json

        raise EvidenceUnavailableError("No campaign_evidence.json file to download.")

    def run_campaign(self, code_version: str = "dashboard-run") -> dict[str, Any]:
        """Run or resume the local simulated campaign. Single-flight.

        Safety properties:
          * Refuses to write into the committed capstone directory.
          * Only ever invokes this project's own module, with no user input
            reaching the command line.
          * Returns immediately with ``already_running`` if a run is active.
        """
        # Guard: never overwrite the released evidence record.
        if self.evidence_dir.resolve() == CAPSTONE_EVIDENCE_DIR.resolve():
            return {
                "started": False,
                "reason": "refused",
                "message": (
                    "Refusing to run: the configured evidence directory is the "
                    "committed capstone record, which is read-only."
                ),
            }

        # Layer 1: stop two threads in THIS process from racing.
        # Non-blocking acquire gives the caller a clear answer instead of a hang.
        if not self._run_lock.acquire(blocking=False):
            return {
                "started": False,
                "reason": "already_running",
                "message": "A campaign run is already in progress.",
            }

        # Layer 2: stop two PROCESSES (Gunicorn workers, or a container
        # sharing the evidence volume) from running at the same time. Without
        # this, concurrent appends would corrupt the evidence hash chain.
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        if not self._file_lock.acquire():
            self._run_lock.release()
            return {
                "started": False,
                "reason": "already_running",
                "message": (
                    "A campaign run is already in progress in another worker "
                    "or container sharing this evidence volume."
                ),
            }

        try:
            self._running = True

            # sys.executable keeps us on the interpreter already running the
            # app. The argument list is fixed; nothing from the HTTP request
            # is interpolated into it.
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "bms_security_lab.main",
                    "--output-dir",
                    str(self.evidence_dir),
                    "--code-version",
                    "dashboard-run",
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )

            result = {
                "started": True,
                "exit_code": completed.returncode,
                "stdout": completed.stdout[-4000:],
                "stderr": completed.stderr[-2000:],
                "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "evidence_dir": str(self.evidence_dir),
            }
            self._last_run = result
            return result
        except subprocess.TimeoutExpired:
            result = {
                "started": True,
                "exit_code": -1,
                "stdout": "",
                "stderr": "Campaign run exceeded the 300 second timeout.",
                "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "evidence_dir": str(self.evidence_dir),
            }
            self._last_run = result
            return result
        finally:
            # Release in reverse order of acquisition. The file lock must be
            # released even if the subprocess raised, otherwise the stale-lock
            # timeout becomes the only way to recover.
            self._running = False
            self._file_lock.release()
            self._run_lock.release()
