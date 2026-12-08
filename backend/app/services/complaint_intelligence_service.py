import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.complaint_intelligence.graph import (
    COMPLAINT_INTELLIGENCE_WORKFLOW_NODES,
    complaint_intelligence_graph,
)
from app.agents.threat_intelligence.normalizer import normalize_indicator
from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.core.logging import logger
from app.database.base import utc_now
from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ComplaintAnalysisResult,
    ExtractedIndicator,
    InvestigationCase,
    RiskAssessment,
)
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    ClassificationIntel,
    ComplaintIntelligenceResultResponse,
    ComplaintIntelligenceStatusResponse,
    ExtractedIndicatorIntel,
    PreliminaryRiskIntel,
)
from app.services.audit_service import record_audit_event
from app.services.llm_provider import get_llm_provider

AGENT_ID = "agent-2"
AGENT_NAME = "Complaint Intelligence"


def _compute_input_fingerprint(complaint: Complaint, processing_mode: str) -> str:
    payload = json.dumps(
        {
            "ncrp_ack_no": complaint.ncrp_ack_no or "",
            "district": complaint.district or "",
            "category": complaint.category or "",
            "channel": complaint.channel or "",
            "loss_amount_inr": round(float(complaint.loss_amount_inr or 0.0), 2),
            "summary": complaint.summary or "",
            "victim_reference": complaint.victim_reference or "",
            "masked_contact": complaint.masked_contact or "",
            "suspect_domain": complaint.suspect_domain or "",
            "suspect_upi": complaint.suspect_upi or "",
            "priority": complaint.priority or "",
            "processing_mode": processing_mode,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _serialize_result(
    db: Session,
    complaint: Complaint,
    analysis: ComplaintAnalysisResult,
    already_analyzed: bool = False,
    workflow_trace: Optional[List[Dict[str, Any]]] = None,
) -> ComplaintIntelligenceResultResponse:
    case_obj = db.get(InvestigationCase, analysis.case_id) if analysis.case_id else None
    indicators = list(
        db.scalars(
            select(ExtractedIndicator)
            .where(ExtractedIndicator.complaint_id == complaint.id)
            .order_by(ExtractedIndicator.id.asc())
        ).all()
    )
    latest_log = (
        db.get(AIAgentExecutionLog, analysis.last_execution_log_id)
        if analysis.last_execution_log_id
        else None
    )
    llm_status = get_llm_provider("complaint_intelligence").get_status().model_dump()

    persisted_trace = json.loads(analysis.workflow_trace_json or "[]")
    effective_trace = workflow_trace if workflow_trace is not None else persisted_trace

    return ComplaintIntelligenceResultResponse(
        analysis_code=analysis.analysis_code,
        complaint_id=complaint.id,
        complaint_code=complaint.complaint_code,
        case_id=analysis.case_id,
        case_code=case_obj.case_code if case_obj else None,
        already_analyzed=already_analyzed,
        processing_mode=analysis.processing_mode,
        llm_provider_status=llm_status,
        classification=ClassificationIntel(
            predicted_category=analysis.predicted_category,
            confidence_score=analysis.classification_confidence,
            rule_match_strength=analysis.rule_match_strength,
            rule_strength_label=analysis.rule_strength_label,
            is_calibrated_confidence=analysis.is_calibrated_confidence,
            classification_method=analysis.classification_method,
            explanation=analysis.classification_explanation,
            relevant_evidence=json.loads(analysis.classification_evidence_json or "[]"),
        ),
        extracted_indicators=[
            ExtractedIndicatorIntel(
                indicator_code=ind.indicator_code,
                indicator_type=ind.indicator_type,
                masked_value=ind.indicator_value,
                confidence_label=ind.confidence_label,
                extraction_method=ind.extraction_method,
                source_context=ind.source_context,
                status=ind.status,
            )
            for ind in indicators
        ],
        fraud_patterns=json.loads(analysis.fraud_patterns_json or "[]"),
        risk_assessment=PreliminaryRiskIntel(
            risk_level=analysis.preliminary_risk_level,
            risk_score=analysis.preliminary_risk_score,
            scoring_method="documented_additive_rubric_v1",
            contributing_factors=json.loads(analysis.risk_factors_json or "[]"),
            explanation=(
                db.get(RiskAssessment, analysis.risk_assessment_id).rationale
                if analysis.risk_assessment_id and db.get(RiskAssessment, analysis.risk_assessment_id)
                else ""
            ),
            missing_information=json.loads(analysis.missing_information_json or "[]"),
            assessment_disclaimer="Preliminary analytical assessment based on unverified complaint data; not an official police determination.",
        ),
        intelligence_summary=analysis.intelligence_summary,
        orchestrator_handoff=json.loads(analysis.orchestrator_handoff_json or "{}"),
        execution_log=latest_log,
        workflow_trace=effective_trace,
    )


def analyze_complaint_by_id(
    db: Session,
    complaint_identifier: str,
    force_reanalyze: bool = False,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> ComplaintIntelligenceResultResponse:
    repo = CyberPatrolRepository(db)
    complaint = repo.get_complaint(complaint_identifier)
    if not complaint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Complaint '{complaint_identifier}' not found.",
        )

    # Guard against concurrent active execution for the same complaint
    running_log = db.scalar(
        select(AIAgentExecutionLog).where(
            AIAgentExecutionLog.agent_name == AGENT_NAME,
            AIAgentExecutionLog.complaint_id == complaint.id,
            AIAgentExecutionLog.status == "Running",
        )
    )
    if running_log:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Complaint '{complaint.complaint_code}' is already being analysed ({running_log.log_code}).",
        )

    provider_status = get_llm_provider("complaint_intelligence").get_status()
    fingerprint = _compute_input_fingerprint(complaint, provider_status.mode)
    existing_analysis = db.scalar(
        select(ComplaintAnalysisResult).where(ComplaintAnalysisResult.complaint_id == complaint.id)
    )
    if (
        existing_analysis
        and not force_reanalyze
        and existing_analysis.input_fingerprint == fingerprint
    ):
        return _serialize_result(db, complaint, existing_analysis, already_analyzed=True)

    started_at = utc_now()
    start_perf = time.perf_counter()
    trace_collector: List[Dict[str, Any]] = []

    exec_log = AIAgentExecutionLog(
        log_code=f"LOG-{uuid.uuid4().hex[:8].upper()}",
        agent_id=AGENT_ID,
        agent_name=AGENT_NAME,
        complaint_id=complaint.id,
        case_id=complaint.case_id,
        execution_mode=provider_status.mode,
        status="Running",
        current_task=f"Analysing complaint {complaint.complaint_code}",
        duration_ms=0,
        message="LangGraph Complaint Intelligence workflow started.",
        started_at=started_at,
        executed_at=started_at,
    )
    db.add(exec_log)
    db.commit()
    db.refresh(exec_log)

    def _persist_in_tx(state: Dict[str, Any]) -> Dict[str, Any]:
        # Ensure associated InvestigationCase exists
        case_obj: Optional[InvestigationCase] = (
            db.get(InvestigationCase, complaint.case_id) if complaint.case_id else None
        )
        classification = state["classification"]
        risk = state["risk_assessment"]
        predicted_cat = classification["predicted_category"]

        if case_obj is None:
            case_obj = InvestigationCase(
                case_code=repo.next_case_code(),
                ncrp_ref=complaint.ncrp_ack_no,
                title=f"{predicted_cat} — {complaint.district}",
                category=predicted_cat,
                district=complaint.district,
                risk_score=risk["risk_score"],
                risk_level=risk["risk_level"],
                case_status="Active Investigation",
                summary=state["intelligence_summary"],
            )
            repo.create_investigation(case_obj)
            complaint.case_id = case_obj.id
        else:
            case_obj.risk_score = risk["risk_score"]
            case_obj.risk_level = risk["risk_level"]

        # Reconcile ExtractedIndicators idempotently (no duplicates or stale extractions on re-analysis)
        existing_indicators = list(
            db.scalars(
                select(ExtractedIndicator).where(ExtractedIndicator.complaint_id == complaint.id)
            ).all()
        )
        existing_by_key = {
            (ind.indicator_type, ind.indicator_value.lower()): ind for ind in existing_indicators
        }
        new_keys = set()
        persisted_count = 0
        for item in state.get("extracted_indicators") or []:
            key = (item["indicator_type"], item["masked_value"].lower())
            new_keys.add(key)
            conf_label = f"{int(round(item['confidence'] * 100))}% ({item['extraction_method']})"
            norm_obj = normalize_indicator(item["indicator_type"], item.get("raw_value", ""))
            norm_hash = norm_obj["normalized_hash"] if norm_obj else ""
            if key in existing_by_key:
                row = existing_by_key[key]
                row.case_id = case_obj.id
                row.confidence_label = conf_label
                row.extraction_method = item["extraction_method"]
                row.source_context = item["source_context"][:300]
                if norm_hash:
                    row.normalized_hash = norm_hash
                row.status = item["verification_status"]
            else:
                new_ind = ExtractedIndicator(
                    indicator_code=f"IND-{uuid.uuid4().hex[:6].upper()}",
                    case_id=case_obj.id,
                    complaint_id=complaint.id,
                    indicator_type=item["indicator_type"],
                    indicator_value=item["masked_value"],
                    relationship_note=f"Extracted from {complaint.complaint_code} (unverified)",
                    confidence_label=conf_label,
                    extraction_method=item["extraction_method"],
                    source_context=item["source_context"][:300],
                    normalized_hash=norm_hash,
                    status=item["verification_status"],
                )
                db.add(new_ind)
                persisted_count += 1

        # Remove stale auto-extracted indicators if complaint narrative changed on force_reanalyze
        for old_key, old_row in existing_by_key.items():
            if old_key not in new_keys and old_row.extraction_method != "manual_or_seed":
                db.delete(old_row)

        # Upsert RiskAssessment for this case & agent
        risk_row = db.scalar(
            select(RiskAssessment).where(
                RiskAssessment.case_id == case_obj.id,
                RiskAssessment.assessed_by == AGENT_NAME,
            )
        )
        if risk_row is None:
            risk_row = RiskAssessment(
                case_id=case_obj.id,
                overall_score=risk["risk_score"],
                risk_level=risk["risk_level"],
                domain_signal_score=next(
                    (f["points"] for f in risk["contributing_factors"] if f["factor"] == "Extracted Indicator Count & Diversity"),
                    0,
                ),
                payment_signal_score=next(
                    (f["points"] for f in risk["contributing_factors"] if f["factor"] == "Reported Financial Loss"),
                    0,
                ),
                threat_feed_score=next(
                    (f["points"] for f in risk["contributing_factors"] if f["factor"] == "Fraud Modus Operandi Patterns"),
                    0,
                ),
                rationale=risk["explanation"],
                assessed_by=AGENT_NAME,
            )
            db.add(risk_row)
            db.flush()
        else:
            risk_row.overall_score = risk["risk_score"]
            risk_row.risk_level = risk["risk_level"]
            risk_row.rationale = risk["explanation"]

        # Upsert ComplaintAnalysisResult
        analysis_row = db.scalar(
            select(ComplaintAnalysisResult).where(ComplaintAnalysisResult.complaint_id == complaint.id)
        )
        handoff = dict(state.get("orchestrator_handoff") or {})
        handoff["case_id"] = case_obj.id
        handoff["case_code"] = case_obj.case_code

        if analysis_row is None:
            analysis_row = ComplaintAnalysisResult(
                analysis_code=f"CIA-{uuid.uuid4().hex[:8].upper()}",
                complaint_id=complaint.id,
                case_id=case_obj.id,
                risk_assessment_id=risk_row.id,
                input_fingerprint=fingerprint,
                processing_mode=state["processing_mode"],
                predicted_category=predicted_cat,
                classification_confidence=classification.get("confidence_score"),
                rule_match_strength=classification.get("rule_match_strength"),
                rule_strength_label=classification.get("rule_strength_label", "Unmatched"),
                is_calibrated_confidence=bool(classification.get("is_calibrated_confidence", False)),
                classification_method=classification["classification_method"],
                classification_explanation=classification["explanation"],
                classification_evidence_json=json.dumps(classification.get("relevant_evidence") or []),
                fraud_patterns_json=json.dumps(state.get("fraud_patterns") or []),
                missing_information_json=json.dumps(risk.get("missing_information") or []),
                risk_factors_json=json.dumps(risk.get("contributing_factors") or []),
                preliminary_risk_level=risk["risk_level"],
                preliminary_risk_score=risk["risk_score"],
                intelligence_summary=state["intelligence_summary"],
                orchestrator_handoff_json=json.dumps(handoff),
                workflow_trace_json=json.dumps(state.get("node_trace") or []),
                last_execution_log_id=exec_log.id,
            )
            db.add(analysis_row)
            db.flush()
        else:
            analysis_row.case_id = case_obj.id
            analysis_row.risk_assessment_id = risk_row.id
            analysis_row.input_fingerprint = fingerprint
            analysis_row.processing_mode = state["processing_mode"]
            analysis_row.predicted_category = predicted_cat
            analysis_row.classification_confidence = classification.get("confidence_score")
            analysis_row.rule_match_strength = classification.get("rule_match_strength")
            analysis_row.rule_strength_label = classification.get("rule_strength_label", "Unmatched")
            analysis_row.is_calibrated_confidence = bool(classification.get("is_calibrated_confidence", False))
            analysis_row.classification_method = classification["classification_method"]
            analysis_row.classification_explanation = classification["explanation"]
            analysis_row.classification_evidence_json = json.dumps(classification.get("relevant_evidence") or [])
            analysis_row.fraud_patterns_json = json.dumps(state.get("fraud_patterns") or [])
            analysis_row.missing_information_json = json.dumps(risk.get("missing_information") or [])
            analysis_row.risk_factors_json = json.dumps(risk.get("contributing_factors") or [])
            analysis_row.preliminary_risk_level = risk["risk_level"]
            analysis_row.preliminary_risk_score = risk["risk_score"]
            analysis_row.intelligence_summary = state["intelligence_summary"]
            analysis_row.orchestrator_handoff_json = json.dumps(handoff)
            analysis_row.workflow_trace_json = json.dumps(state.get("node_trace") or [])
            analysis_row.last_execution_log_id = exec_log.id

        complaint.triage_status = f"Analysed ({predicted_cat} • {risk['risk_level']} Preliminary)"
        exec_log.case_id = case_obj.id

        record_audit_event(
            db=db,
            actor_context=actor_context or {"badge_number": "TN-CCW-4092", "role": "Senior Investigating Officer"},
            action="ANALYZE_COMPLAINT_INTELLIGENCE",
            resource_type="complaint",
            resource_id=complaint.complaint_code,
            detail=f"Category={predicted_cat}, Risk={risk['risk_level']}({risk['risk_score']}), Mode={state['processing_mode']}",
            ip_address=ip_address,
        )
        return {
            "persisted": True,
            "case_code": case_obj.case_code,
            "new_indicators_created": persisted_count,
            "analysis_code": analysis_row.analysis_code,
        }

    initial_state = {
        "complaint_id": complaint.id,
        "complaint_code": complaint.complaint_code,
        "ncrp_ack_no": complaint.ncrp_ack_no,
        "district": complaint.district,
        "reported_category": complaint.category,
        "channel": complaint.channel,
        "loss_amount_inr": complaint.loss_amount_inr,
        "summary_text": complaint.summary,
        "victim_reference": complaint.victim_reference,
        "existing_masked_contact": complaint.masked_contact,
        "existing_suspect_domain": complaint.suspect_domain,
        "existing_suspect_upi": complaint.suspect_upi,
        "priority": complaint.priority,
        "case_id": complaint.case_id,
    }

    try:
        final_state = complaint_intelligence_graph.invoke(
            initial_state,
            config={
                "configurable": {
                    "persist_fn": _persist_in_tx,
                    "trace_collector": trace_collector,
                }
            },
        )

        duration_ms = int((time.perf_counter() - start_perf) * 1000)
        completed_at = utc_now()
        final_trace = final_state.get("node_trace") or trace_collector

        if not final_state.get("is_valid"):
            errors = final_state.get("validation_errors") or ["Invalid complaint input."]
            exec_log.status = "Failed"
            exec_log.completed_at = completed_at
            exec_log.duration_ms = duration_ms
            exec_log.error_detail = "; ".join(errors)
            exec_log.message = "Complaint input validation failed."
            exec_log.workflow_trace_json = json.dumps(final_trace)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="; ".join(errors),
            )

        exec_log.status = "Completed"
        exec_log.completed_at = completed_at
        exec_log.duration_ms = duration_ms
        exec_log.execution_mode = final_state.get("processing_mode", provider_status.mode)
        exec_log.workflow_trace_json = json.dumps(final_trace)
        exec_log.message = (
            f"Completed {final_state.get('processing_mode')} analysis for {complaint.complaint_code}: "
            f"{final_state['classification']['predicted_category']} ({final_state['risk_assessment']['risk_level']})."
        )

        analysis_row = db.scalar(
            select(ComplaintAnalysisResult).where(ComplaintAnalysisResult.complaint_id == complaint.id)
        )
        if analysis_row:
            analysis_row.workflow_trace_json = json.dumps(final_trace)
        db.commit()

        return _serialize_result(
            db,
            complaint,
            analysis_row,
            already_analyzed=False,
            workflow_trace=final_trace,
        )
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        logger.error(
            "Complaint Intelligence workflow failed",
            exc_info=exc,
            extra={"extra_data": {"complaint_code": complaint.complaint_code}},
        )
        failed_trace = list(trace_collector)
        failed_trace.append(
            {
                "step_order": len(failed_trace) + 1,
                "node": "workflow_execution",
                "outcome": "failed",
                "status": "failed",
                "executed_at": utc_now().isoformat(),
                "detail": str(exc),
            }
        )
        # Persist failure status & partial real trace safely on the execution log
        log_row = db.get(AIAgentExecutionLog, exec_log.id)
        if log_row:
            log_row.status = "Failed"
            log_row.completed_at = utc_now()
            log_row.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            log_row.error_detail = str(exc)
            log_row.message = "Workflow execution failed."
            log_row.workflow_trace_json = json.dumps(failed_trace)
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Complaint Intelligence workflow execution failed: {exc}",
        ) from exc


def get_complaint_intelligence_result(
    db: Session, complaint_identifier: str
) -> ComplaintIntelligenceResultResponse:
    repo = CyberPatrolRepository(db)
    complaint = repo.get_complaint(complaint_identifier)
    if not complaint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Complaint '{complaint_identifier}' not found.",
        )
    analysis = db.scalar(
        select(ComplaintAnalysisResult).where(ComplaintAnalysisResult.complaint_id == complaint.id)
    )
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No Complaint Intelligence analysis found for '{complaint.complaint_code}'. Run analyze first.",
        )
    return _serialize_result(db, complaint, analysis, already_analyzed=True)


def get_complaint_intelligence_status(db: Session) -> ComplaintIntelligenceStatusResponse:
    agent_def = next(a for a in SIX_AGENT_DEFINITIONS if a["agent_id"] == AGENT_ID)
    latest_log = db.scalar(
        select(AIAgentExecutionLog)
        .where(AIAgentExecutionLog.agent_name == AGENT_NAME)
        .order_by(AIAgentExecutionLog.id.desc())
        .limit(1)
    )
    llm_status = get_llm_provider("complaint_intelligence").get_status().model_dump()
    return ComplaintIntelligenceStatusResponse(
        agent_id=agent_def["agent_id"],
        agent_name=agent_def["name"],
        role=agent_def["role"],
        status=latest_log.status if latest_log else "Idle",
        execution_mode=llm_status["mode"],
        llm_provider=llm_status,
        workflow_nodes=COMPLAINT_INTELLIGENCE_WORKFLOW_NODES,
        latest_execution=latest_log,
    )
