import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.agents.threat_intelligence.graph import (
    THREAT_INTELLIGENCE_WORKFLOW_NODES,
    threat_intelligence_graph,
)
from app.agents.threat_intelligence.risk_and_findings import assess_correlation_risk
from app.core.logging import logger
from app.database.base import utc_now
from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ComplaintAnalysisResult,
    ExtractedIndicator,
    InvestigationCase,
    RiskAssessment,
    ThreatIntelligenceAnalysis,
    ThreatIntelligenceFinding,
    ThreatIntelligenceRecord,
)
from app.schemas.api_schemas import (
    FraudPatternObservation,
    NormalizedIndicatorItem,
    PaginatedCorrelationsResponse,
    PaginatedThreatResultsResponse,
    RelationshipEdgeItem,
    RelationshipNodeItem,
    ThreatAnalysisResultResponse,
    ThreatCorrelationItem,
    ThreatFindingItem,
    ThreatIntelligenceStatusResponse,
    ThreatNetworkResponse,
    ThreatRiskAssessmentSummary,
)
from app.services.audit_service import record_audit_event
from app.services.llm_provider import get_llm_provider

AGENT_ID = "agent-3"
AGENT_NAME = "Threat Intelligence"
PROCESSING_MODE = "deterministic_correlation"


def _resolve_scope_complaints(
    db: Session,
    complaint_ids: Optional[List[str]] = None,
    case_ids: Optional[List[str]] = None,
) -> List[Complaint]:
    """Resolve targeted complaints by numeric ID, complaint_code, or case filter."""
    if complaint_ids is not None:
        if len(complaint_ids) == 0:
            return []
        resolved: List[Complaint] = []
        seen_ids = set()
        for ident in complaint_ids:
            clean = str(ident).strip()
            comp: Optional[Complaint] = None
            if clean.isdigit():
                comp = db.get(Complaint, int(clean))
            if comp is None:
                comp = db.scalar(select(Complaint).where(Complaint.complaint_code == clean))
            if comp is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Complaint '{ident}' not found.",
                )
            if comp.id not in seen_ids:
                resolved.append(comp)
                seen_ids.add(comp.id)
        return sorted(resolved, key=lambda c: c.id)

    if case_ids is not None:
        if len(case_ids) == 0:
            return []
        resolved_case_ids: List[int] = []
        for ident in case_ids:
            clean = str(ident).strip()
            case_obj: Optional[InvestigationCase] = None
            if clean.isdigit():
                case_obj = db.get(InvestigationCase, int(clean))
            if case_obj is None:
                case_obj = db.scalar(
                    select(InvestigationCase).where(InvestigationCase.case_code == clean)
                )
            if case_obj is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Investigation case '{ident}' not found.",
                )
            resolved_case_ids.append(case_obj.id)
        return list(
            db.scalars(
                select(Complaint)
                .where(Complaint.case_id.in_(resolved_case_ids))
                .order_by(Complaint.id.asc())
            ).all()
        )

    return list(db.scalars(select(Complaint).order_by(Complaint.id.asc())).all())


def _compute_corpus_fingerprint(
    complaints: List[Complaint],
    stored_indicators: List[ExtractedIndicator],
    analysis_results: List[ComplaintAnalysisResult],
) -> str:
    payload = json.dumps(
        {
            "processing_mode": PROCESSING_MODE,
            "complaints": [
                {
                    "id": c.id,
                    "complaint_code": c.complaint_code,
                    "case_id": c.case_id,
                    "district": c.district,
                    "category": c.category,
                    "summary": c.summary,
                    "suspect_domain": c.suspect_domain or "",
                    "suspect_upi": c.suspect_upi or "",
                    "masked_contact": c.masked_contact or "",
                    "loss_amount_inr": round(float(c.loss_amount_inr or 0.0), 2),
                }
                for c in sorted(complaints, key=lambda row: row.id)
            ],
            "indicators": [
                {
                    "id": i.id,
                    "complaint_id": i.complaint_id,
                    "case_id": i.case_id,
                    "indicator_type": i.indicator_type,
                    "indicator_value": i.indicator_value,
                    "normalized_hash": i.normalized_hash or "",
                    "confidence_label": i.confidence_label or "",
                    "extraction_method": i.extraction_method or "",
                }
                for i in sorted(stored_indicators, key=lambda row: row.id)
            ],
            "analyses": [
                {
                    "complaint_id": a.complaint_id,
                    "predicted_category": a.predicted_category,
                    "fraud_patterns_json": a.fraud_patterns_json,
                }
                for a in sorted(analysis_results, key=lambda row: row.complaint_id)
            ],
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _serialize_finding(row: ThreatIntelligenceFinding) -> ThreatFindingItem:
    return ThreatFindingItem(
        finding_id=row.finding_id,
        finding_type=row.finding_type,
        title=row.title,
        description=row.description,
        related_complaints=json.loads(row.related_complaints_json or "[]"),
        related_cases=json.loads(row.related_cases_json or "[]"),
        related_indicators=json.loads(row.related_indicators_json or "[]"),
        supporting_evidence=json.loads(row.supporting_evidence_json or "[]"),
        preliminary_risk_level=row.preliminary_risk_level,
        risk_score=row.risk_score,
        detection_method=row.detection_method,
        verification_status=row.verification_status,
        recommended_action=row.recommended_action,
        created_at=row.created_at.isoformat() if row.created_at else None,
    )


def _serialize_analysis(
    db: Session,
    analysis: ThreatIntelligenceAnalysis,
    already_analyzed: bool = False,
    workflow_trace: Optional[List[Dict[str, Any]]] = None,
) -> ThreatAnalysisResultResponse:
    exec_log = (
        db.get(AIAgentExecutionLog, analysis.execution_log_id)
        if analysis.execution_log_id
        else None
    )
    llm_status = get_llm_provider("threat_intelligence").get_status().model_dump()
    persisted_trace = json.loads(analysis.workflow_trace_json or "[]")
    effective_trace = workflow_trace if workflow_trace is not None else persisted_trace

    finding_rows = list(
        db.scalars(
            select(ThreatIntelligenceFinding)
            .where(ThreatIntelligenceFinding.analysis_id == analysis.id)
            .order_by(ThreatIntelligenceFinding.id.asc())
        ).all()
    )

    correlations = [
        ThreatCorrelationItem(**c) for c in json.loads(analysis.correlations_json or "[]")
    ]
    nodes = [
        RelationshipNodeItem(**n) for n in json.loads(analysis.network_nodes_json or "[]")
    ]
    edges = [
        RelationshipEdgeItem(**e) for e in json.loads(analysis.network_edges_json or "[]")
    ]
    patterns = [
        FraudPatternObservation(**p) for p in json.loads(analysis.fraud_patterns_json or "[]")
    ]
    normalized_inds = [
        NormalizedIndicatorItem(**item)
        for item in json.loads(getattr(analysis, "normalized_indicators_json", "[]") or "[]")
    ]
    matchable_count = sum(1 for item in normalized_inds if item.correlation_eligible)
    masked_count = sum(1 for item in normalized_inds if item.is_masked)
    demo_count = sum(1 for item in normalized_inds if item.is_demo_record)
    risk_dict = json.loads(analysis.risk_assessment_json or "{}")
    if not risk_dict:
        risk_dict = {
            "preliminary_threat_risk_level": analysis.preliminary_threat_level,
            "risk_score": analysis.overall_risk_score,
            "scoring_method": "documented_correlation_rubric_v1",
            "contributing_factors": [],
            "supporting_evidence": [],
            "explanation": "No risk assessment data recorded.",
            "external_reputation_status": "External threat intelligence sources not connected; external reputation verification unavailable.",
            "verification_status": "Unverified — Preliminary Internal Correlation Only",
        }

    return ThreatAnalysisResultResponse(
        analysis_code=analysis.analysis_code,
        already_analyzed=already_analyzed,
        processing_mode=analysis.processing_mode,
        llm_provider_status=llm_status,
        total_complaints_analyzed=analysis.total_complaints_analyzed,
        total_indicators_normalized=analysis.total_indicators_normalized,
        matchable_indicators_count=matchable_count,
        masked_indicators_count=masked_count,
        demo_indicators_count=demo_count,
        normalized_indicators=normalized_inds,
        correlation_count=analysis.correlation_count,
        finding_count=analysis.finding_count,
        correlations=correlations,
        network_nodes=nodes,
        network_edges=edges,
        fraud_patterns=patterns,
        threat_risk_assessment=ThreatRiskAssessmentSummary(**risk_dict),
        findings=[_serialize_finding(row) for row in finding_rows],
        orchestrator_handoff=json.loads(analysis.orchestrator_handoff_json or "{}"),
        workflow_trace=effective_trace,
        execution_log=exec_log,
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
    )


def run_threat_intelligence_analysis(
    db: Session,
    complaint_ids: Optional[List[str]] = None,
    case_ids: Optional[List[str]] = None,
    force_reanalyze: bool = False,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> ThreatAnalysisResultResponse:
    """Execute the 8-node LangGraph Threat Intelligence workflow and persist correlated findings."""
    running_log = db.scalar(
        select(AIAgentExecutionLog).where(
            AIAgentExecutionLog.agent_name == AGENT_NAME,
            AIAgentExecutionLog.status == "Running",
        )
    )
    if running_log:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Threat Intelligence analysis is already running ({running_log.log_code}).",
        )

    complaints = _resolve_scope_complaints(db, complaint_ids=complaint_ids, case_ids=case_ids)
    selected_comp_ids = [c.id for c in complaints]

    stored_indicators: List[ExtractedIndicator] = []
    analysis_results: List[ComplaintAnalysisResult] = []
    cases_by_id: Dict[int, InvestigationCase] = {}

    if selected_comp_ids:
        linked_case_ids = sorted({c.case_id for c in complaints if c.case_id is not None})
        if complaint_ids is None and case_ids is None:
            stored_indicators = list(
                db.scalars(
                    select(ExtractedIndicator).order_by(ExtractedIndicator.id.asc())
                ).all()
            )
        else:
            ind_filter = ExtractedIndicator.complaint_id.in_(selected_comp_ids)
            if linked_case_ids:
                ind_filter = or_(
                    ind_filter,
                    and_(
                        ExtractedIndicator.complaint_id.is_(None),
                        ExtractedIndicator.case_id.in_(linked_case_ids),
                    ),
                )
            stored_indicators = list(
                db.scalars(
                    select(ExtractedIndicator)
                    .where(ind_filter)
                    .order_by(ExtractedIndicator.id.asc())
                ).all()
            )
        analysis_results = list(
            db.scalars(
                select(ComplaintAnalysisResult)
                .where(ComplaintAnalysisResult.complaint_id.in_(selected_comp_ids))
                .order_by(ComplaintAnalysisResult.complaint_id.asc())
            ).all()
        )
        all_case_ids = sorted(
            {cid for cid in linked_case_ids}
            | {ind.case_id for ind in stored_indicators if ind.case_id is not None}
        )
        if all_case_ids:
            for case_row in db.scalars(
                select(InvestigationCase).where(InvestigationCase.id.in_(all_case_ids))
            ).all():
                cases_by_id[case_row.id] = case_row

    fingerprint = _compute_corpus_fingerprint(complaints, stored_indicators, analysis_results)

    if selected_comp_ids and not force_reanalyze:
        existing_analysis = db.scalar(
            select(ThreatIntelligenceAnalysis)
            .where(ThreatIntelligenceAnalysis.input_fingerprint == fingerprint)
            .order_by(ThreatIntelligenceAnalysis.id.desc())
            .limit(1)
        )
        if existing_analysis:
            return _serialize_analysis(db, existing_analysis, already_analyzed=True)

    started_at = utc_now()
    start_perf = time.perf_counter()
    trace_collector: List[Dict[str, Any]] = []
    provider_status = get_llm_provider("threat_intelligence").get_status()

    exec_log = AIAgentExecutionLog(
        log_code=f"LOG-{uuid.uuid4().hex[:8].upper()}",
        agent_id=AGENT_ID,
        agent_name=AGENT_NAME,
        execution_mode=PROCESSING_MODE,
        status="Running",
        current_task=f"Correlating {len(complaints)} complaint(s) across threat indicators",
        duration_ms=0,
        message="LangGraph Threat Intelligence correlation workflow started.",
        started_at=started_at,
        executed_at=started_at,
    )
    db.add(exec_log)
    db.commit()
    db.refresh(exec_log)

    created_analysis_holder: Dict[str, ThreatIntelligenceAnalysis] = {}

    def _persist_in_tx(state: Dict[str, Any]) -> Dict[str, Any]:
        correlations = state.get("correlations") or []
        patterns = state.get("fraud_patterns") or []
        findings = state.get("findings") or []
        overall_risk = state.get("threat_risk_assessment") or {}
        nodes = state.get("network_nodes") or []
        edges = state.get("network_edges") or []
        handoff = state.get("orchestrator_handoff") or {}

        # 1. Sync ThreatIntelligenceRecord rows idempotently for every correlation
        threat_record_by_corr_hash: Dict[str, ThreatIntelligenceRecord] = {}
        case_scores: Dict[int, int] = {}
        for corr in correlations:
            corr_risk = assess_correlation_risk(corr, correlations, patterns)
            rec_code = f"THR-{corr['correlation_id']}"
            primary_case_id: Optional[int] = None
            for comp_id in corr.get("complaint_ids") or []:
                comp_obj = next((c for c in complaints if c.id == comp_id), None)
                if comp_obj and comp_obj.case_id:
                    if primary_case_id is None:
                        primary_case_id = comp_obj.case_id
                    prev = case_scores.get(comp_obj.case_id, 0)
                    if corr_risk["risk_score"] > prev:
                        case_scores[comp_obj.case_id] = corr_risk["risk_score"]

            rec = db.scalar(
                select(ThreatIntelligenceRecord).where(
                    ThreatIntelligenceRecord.record_code == rec_code
                )
            )
            cat_label = corr["categories"][0] if corr["categories"] else "Cross-Complaint Correlation"
            if rec is None:
                rec = ThreatIntelligenceRecord(
                    record_code=rec_code,
                    case_id=primary_case_id,
                    threat_category=cat_label,
                    severity=corr_risk["risk_level"],
                    indicator=f"{corr['indicator_type']}: {corr['masked_indicator']}",
                    blacklist_hits="Unavailable (External Feed Not Connected)",
                    source_feed="Internal Deterministic Cross-Complaint Correlation",
                    summary=corr["evidence_summary"],
                    observed_at=utc_now(),
                )
                db.add(rec)
                db.flush()
            else:
                rec.case_id = primary_case_id or rec.case_id
                rec.threat_category = cat_label
                rec.severity = corr_risk["risk_level"]
                rec.indicator = f"{corr['indicator_type']}: {corr['masked_indicator']}"
                rec.summary = corr["evidence_summary"]
                rec.observed_at = utc_now()

            threat_record_by_corr_hash[corr["normalized_hash"]] = rec

        # 2. Upsert Threat Intelligence RiskAssessment for correlated cases
        for cid, max_score in case_scores.items():
            lvl = (
                "Critical"
                if max_score >= 80
                else ("High" if max_score >= 60 else ("Medium" if max_score >= 38 else "Low"))
            )
            ra = db.scalar(
                select(RiskAssessment).where(
                    RiskAssessment.case_id == cid,
                    RiskAssessment.assessed_by == AGENT_NAME,
                )
            )
            rationale = (
                f"Preliminary cross-complaint indicator correlation risk {max_score}/100 ({lvl}). "
                "Requires investigator verification; external threat feeds are not connected."
            )
            if ra is None:
                ra = RiskAssessment(
                    case_id=cid,
                    overall_score=max_score,
                    risk_level=lvl,
                    threat_feed_score=max_score,
                    rationale=rationale,
                    assessed_by=AGENT_NAME,
                )
                db.add(ra)
            else:
                ra.overall_score = max_score
                ra.risk_level = lvl
                ra.threat_feed_score = max_score
                ra.rationale = rationale

        # 3. Persist ThreatIntelligenceAnalysis snapshot
        analysis_row = ThreatIntelligenceAnalysis(
            analysis_code=f"TIA-{uuid.uuid4().hex[:8].upper()}",
            input_fingerprint=fingerprint,
            processing_mode=state.get("processing_mode", PROCESSING_MODE),
            total_complaints_analyzed=len(complaints),
            total_indicators_normalized=len(state.get("normalized_indicators") or []),
            normalized_indicators_json=json.dumps(state.get("normalized_indicators") or []),
            correlation_count=len(correlations),
            finding_count=len(findings),
            preliminary_threat_level=overall_risk.get("preliminary_threat_risk_level", "Low"),
            overall_risk_score=int(overall_risk.get("risk_score", 0)),
            correlations_json=json.dumps(correlations),
            network_nodes_json=json.dumps(nodes),
            network_edges_json=json.dumps(edges),
            fraud_patterns_json=json.dumps(patterns),
            risk_assessment_json=json.dumps(overall_risk),
            orchestrator_handoff_json=json.dumps(handoff),
            workflow_trace_json=json.dumps(state.get("node_trace") or []),
            execution_log_id=exec_log.id,
        )
        db.add(analysis_row)
        db.flush()

        # 4. Persist ThreatIntelligenceFinding children
        for f in findings:
            rel_ind_list = f.get("related_indicators") or []
            linked_threat_rec_id: Optional[int] = None
            if rel_ind_list:
                norm_h = rel_ind_list[0].get("normalized_hash")
                if norm_h and norm_h in threat_record_by_corr_hash:
                    linked_threat_rec_id = threat_record_by_corr_hash[norm_h].id

            finding_row = ThreatIntelligenceFinding(
                finding_id=f["finding_id"],
                analysis_id=analysis_row.id,
                threat_record_id=linked_threat_rec_id,
                finding_type=f["finding_type"],
                title=f["title"],
                description=f["description"],
                related_complaints_json=json.dumps(f.get("related_complaints") or []),
                related_cases_json=json.dumps(f.get("related_cases") or []),
                related_indicators_json=json.dumps(rel_ind_list),
                supporting_evidence_json=json.dumps(f.get("supporting_evidence") or []),
                preliminary_risk_level=f["preliminary_risk_level"],
                risk_score=int(f["risk_score"]),
                detection_method=f["detection_method"],
                verification_status=f["verification_status"],
                recommended_action=f.get("recommended_action", ""),
            )
            db.add(finding_row)

        record_audit_event(
            db=db,
            actor_context=actor_context
            or {"badge_number": "TN-CCW-4092", "role": "Senior Investigating Officer"},
            action="ANALYZE_THREAT_INTELLIGENCE",
            resource_type="threat_intelligence_analysis",
            resource_id=analysis_row.analysis_code,
            detail=(
                f"Complaints={len(complaints)}, Correlations={len(correlations)}, "
                f"Findings={len(findings)}, Mode={PROCESSING_MODE}"
            ),
            ip_address=ip_address,
        )
        created_analysis_holder["row"] = analysis_row
        return {
            "persisted": True,
            "analysis_code": analysis_row.analysis_code,
            "correlations_persisted": len(correlations),
            "findings_persisted": len(findings),
        }

    initial_state = {
        "complaints_snapshot": [
            {
                "id": c.id,
                "complaint_code": c.complaint_code,
                "case_id": c.case_id,
                "case_code": cases_by_id[c.case_id].case_code
                if c.case_id and c.case_id in cases_by_id
                else None,
                "district": c.district,
                "category": c.category,
                "channel": c.channel,
                "loss_amount_inr": float(c.loss_amount_inr or 0.0),
                "summary": c.summary,
                "suspect_domain": c.suspect_domain,
                "suspect_upi": c.suspect_upi,
                "masked_contact": c.masked_contact,
                "priority": c.priority,
            }
            for c in complaints
        ],
        "cases_snapshot": [
            {
                "id": k.id,
                "case_code": k.case_code,
                "district": k.district,
                "category": k.category,
            }
            for k in cases_by_id.values()
        ],
        "stored_indicators_snapshot": [
            {
                "id": ind.id,
                "indicator_code": ind.indicator_code,
                "complaint_id": ind.complaint_id,
                "case_id": ind.case_id,
                "indicator_type": ind.indicator_type,
                "indicator_value": ind.indicator_value,
                "normalized_hash": ind.normalized_hash or "",
                "extraction_method": ind.extraction_method,
                "confidence_label": ind.confidence_label,
                "status": ind.status,
            }
            for ind in stored_indicators
        ],
        "analysis_results_snapshot": [
            {
                "complaint_id": ar.complaint_id,
                "predicted_category": ar.predicted_category,
                "fraud_patterns": json.loads(ar.fraud_patterns_json or "[]"),
            }
            for ar in analysis_results
        ],
    }

    try:
        final_state = threat_intelligence_graph.invoke(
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
            errors = final_state.get("validation_errors") or [
                "No eligible complaints or indicators available for correlation."
            ]
            exec_log.status = "Failed"
            exec_log.completed_at = completed_at
            exec_log.duration_ms = duration_ms
            exec_log.error_detail = "; ".join(errors)
            exec_log.message = "Threat intelligence input validation failed."
            exec_log.workflow_trace_json = json.dumps(final_trace)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="; ".join(errors),
            )

        analysis_row = created_analysis_holder["row"]
        analysis_row.workflow_trace_json = json.dumps(final_trace)

        exec_log.status = "Completed"
        exec_log.completed_at = completed_at
        exec_log.duration_ms = duration_ms
        exec_log.execution_mode = final_state.get("processing_mode", PROCESSING_MODE)
        exec_log.workflow_trace_json = json.dumps(final_trace)
        exec_log.message = (
            f"Completed {PROCESSING_MODE} run across {len(complaints)} complaint(s): "
            f"{len(final_state.get('correlations') or [])} correlation(s), "
            f"{len(final_state.get('findings') or [])} finding(s)."
        )
        db.commit()
        db.refresh(analysis_row)

        return _serialize_analysis(
            db,
            analysis_row,
            already_analyzed=False,
            workflow_trace=final_trace,
        )
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        logger.error("Threat Intelligence workflow failed", exc_info=exc)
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
        log_row = db.get(AIAgentExecutionLog, exec_log.id)
        if log_row:
            log_row.status = "Failed"
            log_row.completed_at = utc_now()
            log_row.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            log_row.error_detail = str(exc)
            log_row.message = "Threat Intelligence workflow execution failed."
            log_row.workflow_trace_json = json.dumps(failed_trace)
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Threat Intelligence workflow execution failed: {exc}",
        ) from exc


def _resolve_analysis_row(
    db: Session, analysis_code: Optional[str] = None
) -> Optional[ThreatIntelligenceAnalysis]:
    if analysis_code:
        row = db.scalar(
            select(ThreatIntelligenceAnalysis).where(
                ThreatIntelligenceAnalysis.analysis_code == analysis_code
            )
        )
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Threat intelligence analysis '{analysis_code}' not found.",
            )
        return row
    return db.scalar(
        select(ThreatIntelligenceAnalysis)
        .order_by(ThreatIntelligenceAnalysis.id.desc())
        .limit(1)
    )


def get_threat_results(
    db: Session, limit: int = 20, offset: int = 0
) -> PaginatedThreatResultsResponse:
    all_rows = list(
        db.scalars(
            select(ThreatIntelligenceAnalysis).order_by(ThreatIntelligenceAnalysis.id.desc())
        ).all()
    )
    total = len(all_rows)
    sliced = all_rows[offset : offset + limit]
    return PaginatedThreatResultsResponse(
        items=[_serialize_analysis(db, row, already_analyzed=True) for row in sliced],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_threat_correlations(
    db: Session,
    analysis_code: Optional[str] = None,
    limit: int = 20,
    offset: int = 0,
) -> PaginatedCorrelationsResponse:
    row = _resolve_analysis_row(db, analysis_code=analysis_code)
    if not row:
        return PaginatedCorrelationsResponse(
            analysis_code=None, items=[], total=0, limit=limit, offset=offset
        )
    all_corrs = [ThreatCorrelationItem(**c) for c in json.loads(row.correlations_json or "[]")]
    total = len(all_corrs)
    return PaginatedCorrelationsResponse(
        analysis_code=row.analysis_code,
        items=all_corrs[offset : offset + limit],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_threat_network(
    db: Session,
    analysis_code: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> ThreatNetworkResponse:
    row = _resolve_analysis_row(db, analysis_code=analysis_code)
    if not row:
        return ThreatNetworkResponse(
            analysis_code=None,
            nodes=[],
            edges=[],
            total_nodes=0,
            total_edges=0,
            limit=limit,
            offset=offset,
        )
    all_nodes = [RelationshipNodeItem(**n) for n in json.loads(row.network_nodes_json or "[]")]
    all_edges = [RelationshipEdgeItem(**e) for e in json.loads(row.network_edges_json or "[]")]

    sliced_nodes = all_nodes[offset : offset + limit]
    node_id_set = {n.node_id for n in sliced_nodes}
    filtered_edges = [
        e for e in all_edges if e.source in node_id_set and e.target in node_id_set
    ]
    return ThreatNetworkResponse(
        analysis_code=row.analysis_code,
        nodes=sliced_nodes,
        edges=filtered_edges,
        total_nodes=len(all_nodes),
        total_edges=len(all_edges),
        limit=limit,
        offset=offset,
    )


def get_threat_finding_by_id(
    db: Session, finding_id: str, analysis_code: Optional[str] = None
) -> ThreatFindingItem:
    stmt = select(ThreatIntelligenceFinding).where(
        ThreatIntelligenceFinding.finding_id == finding_id
    )
    if analysis_code:
        analysis_row = _resolve_analysis_row(db, analysis_code=analysis_code)
        stmt = stmt.where(ThreatIntelligenceFinding.analysis_id == analysis_row.id)
    stmt = stmt.order_by(ThreatIntelligenceFinding.id.desc()).limit(1)

    finding = db.scalar(stmt)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat intelligence finding '{finding_id}' not found.",
        )
    return _serialize_finding(finding)


def get_threat_intelligence_status(db: Session) -> ThreatIntelligenceStatusResponse:
    agent_def = next(a for a in SIX_AGENT_DEFINITIONS if a["agent_id"] == AGENT_ID)
    latest_log = db.scalar(
        select(AIAgentExecutionLog)
        .where(AIAgentExecutionLog.agent_name == AGENT_NAME)
        .order_by(AIAgentExecutionLog.id.desc())
        .limit(1)
    )
    llm_status = get_llm_provider("threat_intelligence").get_status().model_dump()
    return ThreatIntelligenceStatusResponse(
        agent_id=agent_def["agent_id"],
        agent_name=agent_def["name"],
        role=agent_def["role"],
        status=latest_log.status if latest_log else "Idle",
        execution_mode=agent_def["execution_mode"],
        llm_provider=llm_status,
        workflow_nodes=THREAT_INTELLIGENCE_WORKFLOW_NODES,
        latest_execution=latest_log,
    )
