from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional

from fastapi import HTTPException
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.database.base import utc_now
from app.services.classification_reporting_service import (
    generate_classification_report,
)
from app.services.complaint_intelligence_service import analyze_complaint_by_id
from app.services.payment_intelligence_service import (
    run_payment_intelligence_analysis,
)
from app.services.threat_intelligence_service import run_threat_intelligence_analysis
from app.services.website_investigation_service import (
    run_website_investigation_analysis,
)


def _is_retryable_exception(exc: Exception) -> bool:
    """Retry only genuine transient/operational failures, never 4xx validation or 409 conflicts."""
    if isinstance(exc, HTTPException):
        return exc.status_code >= 500
    if isinstance(exc, OperationalError):
        return True
    return True


def _run_with_isolated_session(
    session_factory: sessionmaker,
    fn: Callable[[Session], Any],
    max_retries: int,
) -> Dict[str, Any]:
    """
    Execute a specialist service function using a dedicated short-lived SQLAlchemy Session,
    capturing exact start/end timestamps, retry count, and output/error cleanly.
    """
    started_at = utc_now()
    attempts = 0
    last_error: Optional[str] = None

    while attempts <= max_retries:
        db_sess: Session = session_factory()
        try:
            result = fn(db_sess)
            completed_at = utc_now()
            return {
                "ok": True,
                "result": result,
                "retry_count": attempts,
                "error_detail": None,
                "started_at": started_at,
                "completed_at": completed_at,
            }
        except Exception as exc:
            last_error = exc.detail if isinstance(exc, HTTPException) else str(exc)
            try:
                db_sess.rollback()
            except Exception:
                pass
            if not _is_retryable_exception(exc) or attempts >= max_retries:
                completed_at = utc_now()
                return {
                    "ok": False,
                    "result": None,
                    "retry_count": attempts,
                    "error_detail": last_error,
                    "started_at": started_at,
                    "completed_at": completed_at,
                }
            attempts += 1
        finally:
            db_sess.close()

    return {
        "ok": False,
        "result": None,
        "retry_count": attempts,
        "error_detail": last_error or "Unknown execution failure",
        "started_at": started_at,
        "completed_at": utc_now(),
    }


def execute_stage1_complaint_intelligence(
    session_factory: sessionmaker,
    complaint_codes: List[str],
    force_reanalyze: bool,
    max_retries: int,
    selection_reason: str,
    actor_context: Optional[dict],
    ip_address: Optional[str],
) -> Dict[str, Any]:
    """Execute Complaint Intelligence sequentially per complaint without aborting siblings on single error."""
    started_at = utc_now()
    analysis_codes: List[str] = []
    log_codes: List[str] = []
    errors: List[str] = []
    max_retry_used = 0

    for ccode in complaint_codes:
        outcome = _run_with_isolated_session(
            session_factory=session_factory,
            fn=lambda s, code=ccode: analyze_complaint_by_id(
                db=s,
                complaint_identifier=code,
                force_reanalyze=force_reanalyze,
                actor_context=actor_context,
                ip_address=ip_address,
            ),
            max_retries=max_retries,
        )
        max_retry_used = max(max_retry_used, outcome["retry_count"])
        if outcome["ok"] and outcome["result"] is not None:
            res = outcome["result"]
            analysis_codes.append(res.analysis_code)
            if res.execution_log and res.execution_log.log_code:
                log_codes.append(res.execution_log.log_code)
        else:
            errors.append(f"{ccode}: {outcome['error_detail']}")

    completed_at = utc_now()
    all_failed = len(analysis_codes) == 0 and len(errors) > 0
    partial_or_failed = len(errors) > 0
    step_status = "failed" if partial_or_failed and len(analysis_codes) == 0 else (
        "completed" if not partial_or_failed else "failed"
    )
    if analysis_codes and errors:
        step_status = "failed"

    return {
        "step_order": 1,
        "stage_name": "stage_1_intake",
        "agent_id": "agent-2",
        "agent_name": "Complaint Intelligence",
        "status": step_status if all_failed or errors else "completed",
        "selection_reason": selection_reason,
        "input_scope": {"complaint_codes": complaint_codes},
        "output_reference": ", ".join(analysis_codes) if analysis_codes else None,
        "specialist_log_code": ", ".join(log_codes) if log_codes else None,
        "retry_count": max_retry_used,
        "max_retries": max_retries,
        "error_detail": "; ".join(errors) if errors else None,
        "started_at": started_at,
        "completed_at": completed_at,
        "analysis_codes": analysis_codes,
    }


def _invoke_stage2_agent(
    agent_id: str,
    step_order: int,
    selection_reason: str,
    session_factory: sessionmaker,
    complaint_codes: List[str],
    force_reanalyze: bool,
    max_retries: int,
    actor_context: Optional[dict],
    ip_address: Optional[str],
) -> Dict[str, Any]:
    if agent_id == "agent-3":
        agent_name = "Threat Intelligence"
        runner = lambda s: run_threat_intelligence_analysis(
            db=s,
            complaint_ids=complaint_codes if complaint_codes else None,
            force_reanalyze=force_reanalyze,
            actor_context=actor_context,
            ip_address=ip_address,
        )
    elif agent_id == "agent-4":
        agent_name = "Website Investigation"
        runner = lambda s: run_website_investigation_analysis(
            db=s,
            complaint_ids=complaint_codes if complaint_codes else None,
            force_reanalyze=force_reanalyze,
            actor_context=actor_context,
            ip_address=ip_address,
        )
    else:
        agent_name = "Payment Intelligence & Risk"
        runner = lambda s: run_payment_intelligence_analysis(
            db=s,
            complaint_ids=complaint_codes if complaint_codes else None,
            force_reanalyze=force_reanalyze,
            actor_context=actor_context,
            ip_address=ip_address,
        )

    outcome = _run_with_isolated_session(
        session_factory=session_factory, fn=runner, max_retries=max_retries
    )
    res = outcome["result"]
    if outcome["ok"] and res is not None and getattr(res, "analysis_code", None):
        return {
            "step_order": step_order,
            "stage_name": "stage_2_specialists",
            "agent_id": agent_id,
            "agent_name": agent_name,
            "status": "completed",
            "selection_reason": selection_reason,
            "input_scope": {"complaint_codes": complaint_codes},
            "output_reference": res.analysis_code,
            "specialist_log_code": res.execution_log.log_code if res.execution_log else None,
            "retry_count": outcome["retry_count"],
            "max_retries": max_retries,
            "error_detail": None,
            "started_at": outcome["started_at"],
            "completed_at": outcome["completed_at"],
            "summary": {
                "analysis_code": res.analysis_code,
                "correlation_count": getattr(res, "correlation_count", 0),
                "finding_count": getattr(res, "finding_count", 0),
            },
        }

    return {
        "step_order": step_order,
        "stage_name": "stage_2_specialists",
        "agent_id": agent_id,
        "agent_name": agent_name,
        "status": "failed",
        "selection_reason": selection_reason,
        "input_scope": {"complaint_codes": complaint_codes},
        "output_reference": None,
        "specialist_log_code": None,
        "retry_count": outcome["retry_count"],
        "max_retries": max_retries,
        "error_detail": outcome["error_detail"] or "Specialist returned no valid output.",
        "started_at": outcome["started_at"],
        "completed_at": outcome["completed_at"],
        "summary": {},
    }


def execute_stage2_specialists(
    session_factory: sessionmaker,
    planned_stage2: List[Dict[str, Any]],
    effective_strategy: str,
    complaint_codes: List[str],
    force_reanalyze: bool,
    max_retries: int,
    starting_step_order: int,
    actor_context: Optional[dict],
    ip_address: Optional[str],
) -> List[Dict[str, Any]]:
    """
    Execute Stage 2 specialist agents (Threat, Website, Payment).
    - Sequential when effective_strategy == 'sequential' (mandatory safe fallback on SQLite).
    - Independent per-worker Session via ThreadPoolExecutor when non-SQLite 'parallel_specialists'.
    """
    if not planned_stage2:
        return []

    if effective_strategy == "parallel_specialists" and len(planned_stage2) > 1:
        results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=min(3, len(planned_stage2))) as pool:
            futures = {
                pool.submit(
                    _invoke_stage2_agent,
                    spec["agent_id"],
                    starting_step_order + idx,
                    spec["reason"],
                    session_factory,
                    complaint_codes,
                    force_reanalyze,
                    max_retries,
                    actor_context,
                    ip_address,
                ): idx
                for idx, spec in enumerate(planned_stage2)
            }
            for fut in as_completed(futures):
                results.append(fut.result())
        results.sort(key=lambda r: r["step_order"])
        return results

    step_results: List[Dict[str, Any]] = []
    for idx, spec in enumerate(planned_stage2):
        step_results.append(
            _invoke_stage2_agent(
                agent_id=spec["agent_id"],
                step_order=starting_step_order + idx,
                selection_reason=spec["reason"],
                session_factory=session_factory,
                complaint_codes=complaint_codes,
                force_reanalyze=force_reanalyze,
                max_retries=max_retries,
                actor_context=actor_context,
                ip_address=ip_address,
            )
        )
    return step_results


def execute_stage3_reporting(
    session_factory: sessionmaker,
    complaint_codes: List[str],
    report_category: str,
    force_reanalyze: bool,
    max_retries: int,
    step_order: int,
    selection_reason: str,
    actor_context: Optional[dict],
    ip_address: Optional[str],
) -> Dict[str, Any]:
    """Execute Classification & Reporting (agent-6) strictly after Stage 1 & Stage 2 settle."""
    outcome = _run_with_isolated_session(
        session_factory=session_factory,
        fn=lambda s: generate_classification_report(
            db=s,
            complaint_ids=complaint_codes if complaint_codes else None,
            report_category=report_category,
            include_markdown=True,
            force_reanalyze=force_reanalyze,
            actor_context=actor_context,
            ip_address=ip_address,
        ),
        max_retries=max_retries,
    )
    res = outcome["result"]
    if outcome["ok"] and res is not None and getattr(res, "report_code", None):
        return {
            "step_order": step_order,
            "stage_name": "stage_3_reporting",
            "agent_id": "agent-6",
            "agent_name": "Classification & Reporting",
            "status": "completed",
            "selection_reason": selection_reason,
            "input_scope": {"complaint_codes": complaint_codes, "report_category": report_category},
            "output_reference": res.report_code,
            "specialist_log_code": res.execution_log.log_code if res.execution_log else None,
            "retry_count": outcome["retry_count"],
            "max_retries": max_retries,
            "error_detail": None,
            "started_at": outcome["started_at"],
            "completed_at": outcome["completed_at"],
            "report_data": {
                "analysis_code": res.analysis_code,
                "report_code": res.report_code,
                "overall_classification": res.overall_classification,
                "preliminary_risk_level": res.preliminary_risk_level,
                "overall_risk_score": res.overall_risk_score,
                "overall_alert_posture": (res.risk_synthesis or {}).get("overall_alert_posture"),
                "highest_specialist_alert": (res.risk_synthesis or {}).get("highest_specialist_alert"),
                "alert_divergence_explanation": (res.risk_synthesis or {}).get("alert_divergence_explanation"),
                "score_metric_type": (res.risk_synthesis or {}).get("score_metric_type"),
                "gap_counts": (res.gaps_and_contradictions or {}).get("counts"),
                "consolidated_findings_count": res.consolidated_findings_count,
                "tier_counts": res.tier_counts,
                "contradictions_count": res.contradictions_count,
                "unresolved_gaps_count": res.unresolved_gaps_count,
                "officer_review_checklist": (res.structured_report or {}).get("officer_review_checklist") or [],
            },
        }

    return {
        "step_order": step_order,
        "stage_name": "stage_3_reporting",
        "agent_id": "agent-6",
        "agent_name": "Classification & Reporting",
        "status": "failed",
        "selection_reason": selection_reason,
        "input_scope": {"complaint_codes": complaint_codes, "report_category": report_category},
        "output_reference": None,
        "specialist_log_code": None,
        "retry_count": outcome["retry_count"],
        "max_retries": max_retries,
        "error_detail": outcome["error_detail"] or "Reporting stage returned no valid report.",
        "started_at": outcome["started_at"],
        "completed_at": outcome["completed_at"],
        "report_data": {},
    }
