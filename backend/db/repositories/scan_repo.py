"""
Scan Repository — PostgreSQL/SQLAlchemy persistence for scans, files,
findings, and SSE replay events.

Secrets such as ``github_token`` are strictly stripped before persistence.
"""

import logging
from typing import Any, Dict, List, Optional

from sqlalchemy import delete, select

from agents.state import strip_secrets
from db.engine import get_session, is_fallback
from db.models import Finding, Scan, ScanEvent, ScanFile
from services.language import detect_language_from_path

logger = logging.getLogger("verifyfix.db.scan_repo")


def _infer_language(file_path: str) -> Optional[str]:
    return detect_language_from_path(file_path)


def _fixture_key_for_vuln(vuln: Dict[str, Any]) -> str:
    cwe_id = vuln.get("cwe_id", "UNKNOWN")
    vuln_name = vuln.get("vulnerability_name") or vuln.get("title") or "Unknown"
    return f"{cwe_id}_{vuln_name.replace(' ', '_').lower()}"


def _parse_int(val: Any) -> Optional[int]:
    try:
        return int(val) if val is not None else None
    except (TypeError, ValueError):
        return None


def _build_finding_rows(scan_id: str, state: Dict[str, Any]) -> List[Finding]:
    """Derive normalized Finding ORM rows from the current pipeline state."""
    candidates = state.get("candidate_vulns") or []
    pruned_kept = state.get("pruned_vulns") or []
    docker_status = state.get("docker_status") or {}
    fixture_stdout = state.get("fixture_stdout") or {}
    fixture_languages = state.get("fixture_languages") or {}
    harness_errors = state.get("harness_error_traces") or {}
    remediations = state.get("final_remediations") or []
    retry_count = int(state.get("retry_count") or 0)

    kept_keys = {_fixture_key_for_vuln(v) for v in pruned_kept if isinstance(v, dict)}
    rem_by_key: Dict[str, Dict[str, Any]] = {}
    for rem in remediations:
        if isinstance(rem, dict):
            rem_by_key[_fixture_key_for_vuln(rem)] = rem

    rows_by_key: Dict[str, Finding] = {}

    for cand in candidates:
        if not isinstance(cand, dict):
            continue
        fkey = _fixture_key_for_vuln(cand)
        file_path = cand.get("file_path", "unknown")
        verdict = docker_status.get(fkey)
        rem = rem_by_key.get(fkey)

        if verdict == "VULNERABILITY_CONFIRMED" or rem is not None:
            stage = "confirmed"
        elif verdict == "SECURE":
            stage = "secure"
        elif verdict == "HARNESS_ERROR":
            stage = "harness_error"
        elif verdict == "INCONCLUSIVE":
            stage = "inconclusive"
        elif pruned_kept and fkey not in kept_keys:
            stage = "pruned"
        else:
            stage = "discovered"

        line_start = _parse_int(cand.get("line_start"))
        line_end = _parse_int(cand.get("line_end"))
        line_range = (
            (rem or {}).get("line_range")
            or cand.get("line_numbers")
            or (f"{line_start}-{line_end}" if line_start is not None and line_end is not None else None)
        )

        defense = (rem or {}).get("defense_in_depth") or []
        if isinstance(defense, str):
            defense = [defense]

        rows_by_key[fkey] = Finding(
            scan_id=scan_id,
            fixture_key=fkey,
            cwe_id=str((rem or cand).get("cwe_id", "UNKNOWN")),
            title=str(
                (rem or {}).get("vulnerability_name")
                or cand.get("vulnerability_name")
                or cand.get("title")
                or "Unknown Vulnerability"
            ),
            language=fixture_languages.get(fkey) or _infer_language(file_path),
            file_path=str((rem or {}).get("file_path") or file_path),
            function_name=cand.get("function_name"),
            line_start=line_start,
            line_end=line_end,
            line_range=line_range,
            stage=stage,
            severity=(rem or {}).get("severity"),
            confidence=cand.get("confidence"),
            source_to_sink_trace=cand.get("source_to_sink_trace") or cand.get("reasoning"),
            suspect_code=cand.get("suspect_code"),
            root_cause=(rem or {}).get("root_cause"),
            execution_proof=(rem or {}).get("execution_proof") or fixture_stdout.get(fkey),
            patch_diff=(rem or {}).get("patch_diff"),
            defense_in_depth=defense,
            harness_error=harness_errors.get(fkey),
            retry_attempts=retry_count if verdict == "HARNESS_ERROR" else 0,
            extra_metadata={
                "in_candidates": True,
                "kept_after_triage": (not pruned_kept) or (fkey in kept_keys),
                "candidate": cand,
                "remediation": rem,
            },
        )

    # Also persist remediations/verdicts that did not originate from candidate_vulns (e.g. mocked DAG runs)
    all_extra_keys = set(rem_by_key.keys()) | set(docker_status.keys())
    for fkey in all_extra_keys:
        if fkey in rows_by_key:
            continue
        rem = rem_by_key.get(fkey)
        verdict = docker_status.get(fkey)
        if verdict == "VULNERABILITY_CONFIRMED" or rem is not None:
            stage = "confirmed"
        elif verdict == "SECURE":
            stage = "secure"
        elif verdict == "HARNESS_ERROR":
            stage = "harness_error"
        else:
            stage = "inconclusive"

        file_path = (rem or {}).get("file_path", "unknown")
        defense = (rem or {}).get("defense_in_depth") or []
        if isinstance(defense, str):
            defense = [defense]

        rows_by_key[fkey] = Finding(
            scan_id=scan_id,
            fixture_key=fkey,
            cwe_id=str((rem or {}).get("cwe_id") or fkey.split("_")[0]),
            title=str((rem or {}).get("vulnerability_name") or (rem or {}).get("title") or fkey),
            language=fixture_languages.get(fkey) or _infer_language(file_path),
            file_path=str(file_path),
            line_range=(rem or {}).get("line_range"),
            stage=stage,
            severity=(rem or {}).get("severity"),
            root_cause=(rem or {}).get("root_cause"),
            execution_proof=(rem or {}).get("execution_proof") or fixture_stdout.get(fkey),
            patch_diff=(rem or {}).get("patch_diff"),
            defense_in_depth=defense,
            harness_error=harness_errors.get(fkey),
            retry_attempts=retry_count if verdict == "HARNESS_ERROR" else 0,
            extra_metadata={
                "in_candidates": False,
                "kept_after_triage": rem is not None,
                "remediation": rem,
            },
        )

    return list(rows_by_key.values())


def save_scan(scan_id: str, state: Dict[str, Any], *, completed: bool = False) -> None:
    """Insert or update a scan state (with secrets stripped) in the database."""
    if is_fallback():
        return

    safe_state = strip_secrets(state)
    exec_step = str(safe_state.get("execution_step") or "INITIALIZED")
    error_msg = safe_state.get("error")
    if completed:
        status = "failed" if error_msg or exec_step == "ERROR" else "completed"
    else:
        status = "failed" if exec_step == "ERROR" else "running"

    try:
        with get_session() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                scan = Scan(
                    id=scan_id,
                    repo_owner=str(safe_state.get("repo_owner") or "unknown"),
                    repo_name=str(safe_state.get("repo_name") or "unknown"),
                    branch_name=str(safe_state.get("branch_name") or "main"),
                )
                session.add(scan)

            scan.repo_owner = str(safe_state.get("repo_owner") or scan.repo_owner)
            scan.repo_name = str(safe_state.get("repo_name") or scan.repo_name)
            scan.branch_name = str(safe_state.get("branch_name") or scan.branch_name)
            if safe_state.get("user_id") and not scan.user_id:
                scan.user_id = str(safe_state["user_id"])
            scan.execution_step = exec_step
            scan.status = status
            scan.completed = bool(completed or scan.completed)
            scan.retry_count = int(safe_state.get("retry_count") or 0)
            scan.target_diff = str(safe_state.get("target_diff") or "")
            scan.file_tree = str(safe_state.get("file_tree") or "")
            scan.analyzed_context_summary = str(safe_state.get("analyzed_context_summary") or "")
            scan.summary = dict(safe_state.get("summary") or {})
            scan.rag_context = dict(safe_state.get("rag_context") or {})
            scan.logs = list(safe_state.get("logs") or [])
            scan.error_message = str(error_msg) if error_msg else None
            scan.started_at = safe_state.get("started_at")
            scan.completed_at = safe_state.get("completed_at")
            session.flush()

            # Sync ingested files only when populated
            full_files = safe_state.get("full_files") or {}
            dep_files = safe_state.get("dependency_files") or {}
            if full_files or dep_files:
                session.execute(delete(ScanFile).where(ScanFile.scan_id == scan_id))
                for path, content in full_files.items():
                    session.add(
                        ScanFile(
                            scan_id=scan_id,
                            file_path=path,
                            file_kind="changed",
                            language=_infer_language(path),
                            content=content or "",
                        )
                    )
                for path, content in dep_files.items():
                    session.add(
                        ScanFile(
                            scan_id=scan_id,
                            file_path=path,
                            file_kind="dependency",
                            language=_infer_language(path),
                            content=content or "",
                        )
                    )

            # Sync normalized findings
            if (
                safe_state.get("candidate_vulns")
                or safe_state.get("docker_status")
                or safe_state.get("final_remediations")
            ):
                session.execute(delete(Finding).where(Finding.scan_id == scan_id))
                for row in _build_finding_rows(scan_id, safe_state):
                    session.add(row)

    except Exception as exc:
        logger.error(f"save_scan failed for {scan_id}: {exc}")


def mark_scan_completed(scan_id: str, state: Dict[str, Any]) -> None:
    """Persist final scan state marked as completed."""
    save_scan(scan_id, state, completed=True)


def push_scan_event(scan_id: str, event: Dict[str, Any], seq: int) -> None:
    """Persist an ordered SSE event for replay on reconnect or after restart."""
    if is_fallback():
        return
    try:
        with get_session() as session:
            session.add(
                ScanEvent(
                    scan_id=scan_id,
                    seq=seq,
                    event_type=str(event.get("event") or "message"),
                    payload=dict(event.get("data") or {}),
                )
            )
    except Exception as exc:
        logger.error(f"push_scan_event failed for {scan_id} seq={seq}: {exc}")


def get_scan_events(scan_id: str, from_seq: int = 0) -> List[Dict[str, Any]]:
    """Retrieve persisted SSE events for a scan starting at ``from_seq``."""
    if is_fallback():
        return []
    try:
        with get_session() as session:
            rows = session.execute(
                select(ScanEvent)
                .where(ScanEvent.scan_id == scan_id, ScanEvent.seq >= from_seq)
                .order_by(ScanEvent.seq.asc())
            ).scalars().all()
            return [
                {"seq": row.seq, "event": row.event_type, "data": row.payload}
                for row in rows
            ]
    except Exception as exc:
        logger.error(f"get_scan_events failed for {scan_id}: {exc}")
        return []


def _scan_to_state(scan: Scan) -> Dict[str, Any]:
    """Reconstruct a VerifyFixState-compatible dict from ORM objects."""
    full_files: Dict[str, str] = {}
    dependency_files: Dict[str, str] = {}
    for f in scan.files:
        if f.file_kind == "dependency":
            dependency_files[f.file_path] = f.content
        else:
            full_files[f.file_path] = f.content

    candidate_vulns: List[Dict[str, Any]] = []
    pruned_vulns: List[Dict[str, Any]] = []
    docker_status: Dict[str, str] = {}
    fixture_stdout: Dict[str, str] = {}
    fixture_languages: Dict[str, str] = {}
    harness_error_traces: Dict[str, str] = {}
    final_remediations: List[Dict[str, Any]] = []

    stage_to_verdict = {
        "confirmed": "VULNERABILITY_CONFIRMED",
        "secure": "SECURE",
        "harness_error": "HARNESS_ERROR",
        "inconclusive": "INCONCLUSIVE",
    }

    for finding in scan.findings:
        meta = finding.extra_metadata or {}
        if meta.get("in_candidates") and isinstance(meta.get("candidate"), dict):
            candidate_vulns.append(meta["candidate"])
            if meta.get("kept_after_triage"):
                pruned_vulns.append(meta["candidate"])

        if finding.fixture_key and finding.stage in stage_to_verdict:
            docker_status[finding.fixture_key] = stage_to_verdict[finding.stage]
        if finding.fixture_key and finding.language:
            fixture_languages[finding.fixture_key] = finding.language
        if finding.fixture_key and finding.execution_proof:
            fixture_stdout[finding.fixture_key] = finding.execution_proof
        if finding.fixture_key and finding.harness_error:
            harness_error_traces[finding.fixture_key] = finding.harness_error

        if isinstance(meta.get("remediation"), dict):
            final_remediations.append(meta["remediation"])

    return {
        "scan_id": scan.id,
        "user_id": scan.user_id,
        "repo_owner": scan.repo_owner,
        "repo_name": scan.repo_name,
        "branch_name": scan.branch_name,
        "target_diff": scan.target_diff,
        "full_files": full_files,
        "dependency_files": dependency_files,
        "file_tree": scan.file_tree,
        "analyzed_context_summary": scan.analyzed_context_summary,
        "candidate_vulns": candidate_vulns,
        "rag_context": dict(scan.rag_context or {}),
        "pruned_vulns": pruned_vulns,
        "docker_status": docker_status,
        "fixture_stdout": fixture_stdout,
        "fixture_languages": fixture_languages,
        "harness_error_traces": harness_error_traces,
        "retry_count": scan.retry_count,
        "final_remediations": final_remediations,
        "summary": dict(scan.summary or {}),
        "execution_step": scan.execution_step,
        "logs": list(scan.logs or []),
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "error": scan.error_message,
        "_completed": scan.completed,
    }


def get_scan_state(scan_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a scan from the database and reconstruct its state dict."""
    if is_fallback():
        return None
    try:
        with get_session() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return None
            return _scan_to_state(scan)
    except Exception as exc:
        logger.error(f"get_scan_state failed for {scan_id}: {exc}")
        return None


def is_scan_completed(scan_id: str) -> Optional[bool]:
    """Return completion status for a persisted scan, or None if not found."""
    if is_fallback():
        return None
    try:
        with get_session() as session:
            return session.execute(
                select(Scan.completed).where(Scan.id == scan_id)
            ).scalar_one_or_none()
    except Exception as exc:
        logger.error(f"is_scan_completed failed for {scan_id}: {exc}")
        return None


def get_scan_owner(scan_id: str) -> Optional[str]:
    """Return the owning user_id for a persisted scan, or None."""
    if is_fallback():
        return None
    try:
        with get_session() as session:
            return session.execute(
                select(Scan.user_id).where(Scan.id == scan_id)
            ).scalar_one_or_none()
    except Exception as exc:
        logger.error(f"get_scan_owner failed for {scan_id}: {exc}")
        return None


def list_scans(limit: int = 50, user_id: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Return recent persisted scans keyed by scan_id, optionally filtered by user_id."""
    if is_fallback():
        return {}
    try:
        with get_session() as session:
            stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
            if user_id is not None:
                stmt = stmt.where(Scan.user_id == user_id)
            rows = session.execute(stmt).scalars().all()
            return {
                row.id: {
                    "execution_step": row.execution_step,
                    "status": row.status,
                    "completed": row.completed,
                    "repo": f"{row.repo_owner}/{row.repo_name}",
                    "branch": row.branch_name,
                    "started_at": row.started_at,
                    "completed_at": row.completed_at,
                    "user_id": row.user_id,
                }
                for row in rows
            }
    except Exception as exc:
        logger.error(f"list_scans failed: {exc}")
        return {}
