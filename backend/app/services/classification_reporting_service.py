import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.classification_reporting.graph import (
    CLASSIFICATION_REPORTING_WORKFLOW_NODES,
    classification_reporting_graph,
)
from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.core.logging import logger
from app.database.base import utc_now
from app.models.domain import (
    AIAgentExecutionLog,
    ClassificationConsolidatedItem,
    ClassificationReportAnalysis,
    Complaint,
    ComplaintAnalysisResult,
    InvestigationCase,
    InvestigationEvidence,
    InvestigationReport,
    PaymentIntelligenceAnalysis,
    PaymentIntelligenceFinding,
    RiskAssessment,
    ThreatIntelligenceAnalysis,
    ThreatIntelligenceFinding,
    WebsiteInvestigationAnalysis,
    WebsiteInvestigationFinding,
)
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    ClassificationReportResultResponse,
    ClassificationReportingStatusResponse,
    ConsolidatedFindingItemResponse,
    PaginatedClassificationResultsResponse,
)
from app.services.audit_service import record_audit_event
from app.services.llm_provider import get_llm_provider
from app.services.threat_intelligence_service import _resolve_scope_complaints

AGENT_ID = "agent-6"
AGENT_NAME = "Classification & Reporting"
PROCESSING_MODE = "deterministic_passive"


def _compute_report_fingerprint(
    complaints: List[Complaint],
    cases: List[InvestigationCase],
    evidence_rows: List[InvestigationEvidence],
    ci_rows: List[ComplaintAnalysisResult],
    ti_row: Optional[ThreatIntelligenceAnalysis],
    wi_row: Optional[WebsiteInvestigationAnalysis],
    pi_row: Optional[PaymentIntelligenceAnalysis],
    report_category: str,
    include_markdown: bool,
) -> str:
    payload = json.dumps(
        {
            "processing_mode": PROCESSING_MODE,
            "synthesis_schema_version": "v2_audit_remediated",
            "report_category": report_category,
            "include_markdown": include_markdown,
            "complaints": [
                {
                    "code": c.complaint_code,
                    "category": c.category,
                    "district": c.district,
                    "priority": c.priority,
                    "summary": c.summary,
                    "suspect_domain": c.suspect_domain,
                    "suspect_upi": c.suspect_upi,
                    "loss_amount_inr": round(float(c.loss_amount_inr or 0.0), 2),
                    "case_id": c.case_id,
                }
                for c in sorted(complaints, key=lambda r: r.id)
            ],
            "cases": [
                {"code": k.case_code, "category": k.category, "risk_score": k.risk_score, "summary": k.summary}
                for k in sorted(cases, key=lambda r: r.id)
            ],
            "evidence": [
                {
                    "code": e.evidence_code,
                    "artifact_name": e.artifact_name,
                    "sha256": e.sha256_hash,
                    "storage_path": e.storage_path,
                }
                for e in sorted(evidence_rows, key=lambda r: r.id)
            ],
            "ci_snapshots": [
                {
                    "code": a.analysis_code,
                    "pred": a.predicted_category,
                    "risk": a.preliminary_risk_score,
                    "strength": a.rule_match_strength,
                    "missing": a.missing_information_json,
                }
                for a in sorted(ci_rows, key=lambda r: r.id)
            ],
            "ti_snapshot": (
                {
                    "code": ti_row.analysis_code,
                    "score": ti_row.overall_risk_score,
                    "corr": ti_row.correlation_count,
                    "find": ti_row.finding_count,
                }
                if ti_row
                else None
            ),
            "wi_snapshot": (
                {
                    "code": wi_row.analysis_code,
                    "score": wi_row.overall_risk_score,
                    "corr": wi_row.correlation_count,
                    "find": wi_row.finding_count,
                }
                if wi_row
                else None
            ),
            "pi_snapshot": (
                {
                    "code": pi_row.analysis_code,
                    "score": pi_row.overall_risk_score,
                    "corr": pi_row.correlation_count,
                    "find": pi_row.finding_count,
                }
                if pi_row
                else None
            ),
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _serialize_consolidated_item(row: ClassificationConsolidatedItem) -> ConsolidatedFindingItemResponse:
    diff_raw = json.loads(row.specialist_differences_json or "null")
    return ConsolidatedFindingItemResponse(
        item_code=row.item_code,
        source_agent=row.source_agent,
        source_finding_ids=json.loads(row.source_finding_ids_json or "[]"),
        evidence_tier=row.evidence_tier,
        confidence_label=row.confidence_label,
        verification_status=row.verification_status,
        factual_verification_status=row.factual_verification_status,
        title=row.title,
        description=row.description,
        related_complaints=json.loads(row.related_complaints_json or "[]"),
        related_cases=json.loads(row.related_cases_json or "[]"),
        masked_indicators=json.loads(row.masked_indicators_json or "[]"),
        provenance_chain=json.loads(row.provenance_json or "[]"),
        specialist_differences=diff_raw if isinstance(diff_raw, dict) else None,
    )


def _serialize_report_analysis(
    db: Session,
    analysis: ClassificationReportAnalysis,
    already_generated: bool = False,
    workflow_trace: Optional[List[Dict[str, Any]]] = None,
) -> ClassificationReportResultResponse:
    exec_log = (
        db.get(AIAgentExecutionLog, analysis.execution_log_id)
        if analysis.execution_log_id
        else None
    )
    llm_status = get_llm_provider("classification_reporting").get_status().model_dump()
    persisted_trace = json.loads(analysis.workflow_trace_json or "[]")
    effective_trace = workflow_trace if workflow_trace is not None else persisted_trace

    item_rows = list(
        db.scalars(
            select(ClassificationConsolidatedItem)
            .where(ClassificationConsolidatedItem.analysis_id == analysis.id)
            .order_by(ClassificationConsolidatedItem.id.asc())
        ).all()
    )

    return ClassificationReportResultResponse(
        analysis_code=analysis.analysis_code,
        report_code=analysis.report_code,
        already_generated=already_generated,
        processing_mode=analysis.processing_mode,
        llm_provider_status=llm_status,
        report_category=analysis.report_category,
        overall_classification=analysis.overall_classification,
        preliminary_risk_level=analysis.preliminary_risk_level,
        overall_risk_score=analysis.overall_risk_score,
        consolidated_findings_count=analysis.consolidated_findings_count,
        tier_counts={
            "confirmed_observation": analysis.confirmed_count,
            "exact_identifier_match": analysis.exact_match_count,
            "heuristic_signal": analysis.heuristic_count,
            "unverified_or_demo_intelligence": analysis.unverified_count,
        },
        contradictions_count=analysis.contradictions_count,
        unresolved_gaps_count=analysis.unresolved_gaps_count,
        consolidated_findings=[_serialize_consolidated_item(r) for r in item_rows],
        evidence_availability_matrix=json.loads(analysis.evidence_availability_json or "{}"),
        gaps_and_contradictions=json.loads(analysis.gaps_and_contradictions_json or "{}"),
        timeline=json.loads(analysis.timeline_json or "[]"),
        risk_synthesis=json.loads(analysis.risk_synthesis_json or "{}"),
        structured_report=json.loads(analysis.structured_report_json or "{}"),
        markdown_content=analysis.markdown_content or "",
        orchestrator_handoff=json.loads(analysis.orchestrator_handoff_json or "{}"),
        workflow_trace=effective_trace,
        execution_log=exec_log,
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
    )


def _filter_finding_for_scope(
    rel_complaints: List[str],
    rel_cases: List[str],
    scope_comp_codes: set,
    scope_case_codes: set,
    is_filtered: bool,
) -> bool:
    if not is_filtered:
        return True
    if scope_comp_codes.intersection(rel_complaints) or scope_case_codes.intersection(rel_cases):
        return True
    return False


def generate_classification_report(
    db: Session,
    case_ids: Optional[List[str]] = None,
    complaint_ids: Optional[List[str]] = None,
    report_category: str = "Investigation Dossier",
    include_markdown: bool = True,
    force_reanalyze: bool = False,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> ClassificationReportResultResponse:
    """Execute the 8-node Classification & Reporting workflow and persist officer-ready dossier."""
    running_log = db.scalar(
        select(AIAgentExecutionLog).where(
            AIAgentExecutionLog.agent_name == AGENT_NAME,
            AIAgentExecutionLog.status == "Running",
        )
    )
    if running_log:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Classification & Reporting workflow is already running ({running_log.log_code}).",
        )

    is_filtered = bool(case_ids is not None or complaint_ids is not None)
    cases: List[InvestigationCase] = []
    complaints: List[Complaint] = []

    if case_ids is not None:
        if len(case_ids) > 0:
            for ident in case_ids:
                clean = str(ident).strip()
                k = db.get(InvestigationCase, int(clean)) if clean.isdigit() else None
                if k is None:
                    k = db.scalar(select(InvestigationCase).where(InvestigationCase.case_code == clean))
                if k is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"Investigation case '{ident}' not found.",
                    )
                if k not in cases:
                    cases.append(k)
            resolved_cids = [k.id for k in cases]
            complaints = list(
                db.scalars(
                    select(Complaint)
                    .where(Complaint.case_id.in_(resolved_cids))
                    .order_by(Complaint.id.asc())
                ).all()
            )
    elif complaint_ids is not None:
        complaints = _resolve_scope_complaints(db, complaint_ids=complaint_ids)
        linked_cids = sorted({c.case_id for c in complaints if c.case_id is not None})
        if linked_cids:
            cases = list(
                db.scalars(
                    select(InvestigationCase)
                    .where(InvestigationCase.id.in_(linked_cids))
                    .order_by(InvestigationCase.id.asc())
                ).all()
            )
    else:
        complaints = list(db.scalars(select(Complaint).order_by(Complaint.id.asc())).all())
        cases = list(db.scalars(select(InvestigationCase).order_by(InvestigationCase.id.asc())).all())

    comp_ids = [c.id for c in complaints]
    case_id_list = [k.id for k in cases]
    scope_comp_codes = {c.complaint_code for c in complaints}
    scope_case_codes = {k.case_code for k in cases}
    cases_by_id = {k.id: k for k in cases}

    evidence_rows: List[InvestigationEvidence] = []
    if case_id_list:
        evidence_rows = list(
            db.scalars(
                select(InvestigationEvidence)
                .where(InvestigationEvidence.case_id.in_(case_id_list))
                .order_by(InvestigationEvidence.id.asc())
            ).all()
        )

    ci_rows: List[ComplaintAnalysisResult] = []
    if comp_ids:
        ci_rows = list(
            db.scalars(
                select(ComplaintAnalysisResult)
                .where(ComplaintAnalysisResult.complaint_id.in_(comp_ids))
                .order_by(ComplaintAnalysisResult.id.asc())
            ).all()
        )

    latest_ti = db.scalar(
        select(ThreatIntelligenceAnalysis).order_by(ThreatIntelligenceAnalysis.id.desc()).limit(1)
    )
    latest_wi = db.scalar(
        select(WebsiteInvestigationAnalysis).order_by(WebsiteInvestigationAnalysis.id.desc()).limit(1)
    )
    latest_pi = db.scalar(
        select(PaymentIntelligenceAnalysis).order_by(PaymentIntelligenceAnalysis.id.desc()).limit(1)
    )

    ti_findings: List[ThreatIntelligenceFinding] = []
    if latest_ti:
        ti_findings = [
            f
            for f in db.scalars(
                select(ThreatIntelligenceFinding)
                .where(ThreatIntelligenceFinding.analysis_id == latest_ti.id)
                .order_by(ThreatIntelligenceFinding.id.asc())
            ).all()
            if _filter_finding_for_scope(
                json.loads(f.related_complaints_json or "[]"),
                json.loads(f.related_cases_json or "[]"),
                scope_comp_codes,
                scope_case_codes,
                is_filtered,
            )
        ]

    wi_findings: List[WebsiteInvestigationFinding] = []
    if latest_wi:
        wi_findings = [
            f
            for f in db.scalars(
                select(WebsiteInvestigationFinding)
                .where(WebsiteInvestigationFinding.analysis_id == latest_wi.id)
                .order_by(WebsiteInvestigationFinding.id.asc())
            ).all()
            if _filter_finding_for_scope(
                json.loads(f.related_complaints_json or "[]"),
                json.loads(f.related_cases_json or "[]"),
                scope_comp_codes,
                scope_case_codes,
                is_filtered,
            )
        ]

    pi_findings: List[PaymentIntelligenceFinding] = []
    if latest_pi:
        pi_findings = [
            f
            for f in db.scalars(
                select(PaymentIntelligenceFinding)
                .where(PaymentIntelligenceFinding.analysis_id == latest_pi.id)
                .order_by(PaymentIntelligenceFinding.id.asc())
            ).all()
            if _filter_finding_for_scope(
                json.loads(f.related_complaints_json or "[]"),
                json.loads(f.related_cases_json or "[]"),
                scope_comp_codes,
                scope_case_codes,
                is_filtered,
            )
        ]

    ti_in_scope = bool(
        latest_ti
        and (
            not is_filtered
            or ti_findings
            or any(
                item.get("complaint_code") in scope_comp_codes
                for item in json.loads(getattr(latest_ti, "normalized_indicators_json", "[]") or "[]")
            )
        )
    )
    wi_in_scope = bool(
        latest_wi
        and (
            not is_filtered
            or wi_findings
            or any(
                item.get("complaint_code") in scope_comp_codes
                for item in json.loads(latest_wi.normalized_websites_json or "[]")
            )
        )
    )
    pi_in_scope = bool(
        latest_pi
        and (
            not is_filtered
            or pi_findings
            or any(
                item.get("complaint_code") in scope_comp_codes
                for item in json.loads(latest_pi.normalized_payments_json or "[]")
            )
        )
    )

    has_scope = bool(complaints or cases)
    fingerprint = _compute_report_fingerprint(
        complaints=complaints,
        cases=cases,
        evidence_rows=evidence_rows,
        ci_rows=ci_rows,
        ti_row=latest_ti if ti_in_scope else None,
        wi_row=latest_wi if wi_in_scope else None,
        pi_row=latest_pi if pi_in_scope else None,
        report_category=report_category,
        include_markdown=include_markdown,
    )

    if has_scope and not force_reanalyze:
        existing = db.scalar(
            select(ClassificationReportAnalysis)
            .where(ClassificationReportAnalysis.input_fingerprint == fingerprint)
            .order_by(ClassificationReportAnalysis.id.desc())
            .limit(1)
        )
        if existing:
            return _serialize_report_analysis(db, existing, already_generated=True)

    started_at = utc_now()
    report_generated_at = utc_now()
    pending_report_code = f"RPT-C-{uuid.uuid4().hex[:6].upper()}"
    start_perf = time.perf_counter()
    trace_collector: List[Dict[str, Any]] = []

    exec_log = AIAgentExecutionLog(
        log_code=f"LOG-{uuid.uuid4().hex[:8].upper()}",
        agent_id=AGENT_ID,
        agent_name=AGENT_NAME,
        case_id=cases[0].id if cases else None,
        execution_mode=PROCESSING_MODE,
        status="Running",
        current_task=f"Compiling consolidated dossier across {len(complaints)} complaint(s)",
        duration_ms=0,
        message="LangGraph Classification & Reporting workflow started.",
        started_at=started_at,
        executed_at=started_at,
    )
    db.add(exec_log)
    db.commit()
    db.refresh(exec_log)

    created_holder: Dict[str, ClassificationReportAnalysis] = {}

    def _persist_in_tx(state: Dict[str, Any]) -> Dict[str, Any]:
        classified = state.get("classified_findings") or []
        tier_counts = state.get("tier_counts") or {}
        matrix = state.get("evidence_availability_matrix") or {}
        contradictions = state.get("contradictions") or []
        norm_diffs = state.get("category_normalization_differences") or []
        missing = state.get("missing_evidence_items") or []
        questions = state.get("unresolved_questions") or []
        timeline = state.get("timeline") or []
        risk_synthesis = state.get("risk_synthesis") or {}
        structured = state.get("structured_report") or {}
        md_text = state.get("markdown_content") or ""
        handoff = state.get("orchestrator_handoff") or {}

        report_code = state.get("pending_report_code") or pending_report_code
        header = structured.get("header") or {}
        primary_case_id = cases[0].id if cases else None
        summary_snippet = md_text[:3500] if md_text else header.get("verification_banner", "")

        # 1. Persist new InvestigationReport row without disturbing seeded RPT-2026-* records
        report_row = InvestigationReport(
            report_code=report_code,
            case_id=primary_case_id,
            title=state.get("report_title") or "Consolidated Investigation Dossier",
            report_category=report_category,
            district=header.get("district") or "Unspecified",
            generated_by="Classification & Reporting Agent (Deterministic)",
            status="Requires Officer Verification",
            summary_content=summary_snippet,
        )
        db.add(report_row)
        db.flush()

        # 2. Upsert RiskAssessment for linked cases
        synth_score = int(risk_synthesis.get("risk_score") or 0)
        synth_level = risk_synthesis.get("preliminary_risk_level") or "Low"
        for k in cases:
            ra = db.scalar(
                select(RiskAssessment).where(
                    RiskAssessment.case_id == k.id,
                    RiskAssessment.assessed_by == AGENT_NAME,
                )
            )
            rationale = (
                f"Cross-agent evidence/correlation synthesis {synth_score}/100 ({synth_level}); "
                f"{risk_synthesis.get('overall_alert_posture', '')}. Report {report_code} requires officer verification."
            )
            if ra is None:
                db.add(
                    RiskAssessment(
                        case_id=k.id,
                        overall_score=synth_score,
                        risk_level=synth_level,
                        rationale=rationale,
                        assessed_by=AGENT_NAME,
                    )
                )
            else:
                ra.overall_score = synth_score
                ra.risk_level = synth_level
                ra.rationale = rationale

        # 3. Persist ClassificationReportAnalysis snapshot
        gap_counts = (structured.get("gaps_and_contradictions") or {}).get("counts") or {
            "substantive_contradictions_count": len(contradictions),
            "category_normalization_differences_count": len(norm_diffs),
            "missing_evidence_items_count": len(missing),
            "unresolved_questions_count": len(questions),
            "total_unresolved_items_count": len(missing) + len(questions),
        }
        analysis_row = ClassificationReportAnalysis(
            analysis_code=f"CRA-{uuid.uuid4().hex[:8].upper()}",
            report_code=report_code,
            case_id=primary_case_id,
            input_fingerprint=fingerprint,
            processing_mode=state.get("processing_mode", PROCESSING_MODE),
            report_category=report_category,
            overall_classification=state.get("overall_classification") or "Unclassified",
            preliminary_risk_level=synth_level,
            overall_risk_score=synth_score,
            consolidated_findings_count=len(classified),
            confirmed_count=int(tier_counts.get("confirmed_observation", 0)),
            exact_match_count=int(tier_counts.get("exact_identifier_match", 0)),
            heuristic_count=int(tier_counts.get("heuristic_signal", 0)),
            unverified_count=int(tier_counts.get("unverified_or_demo_intelligence", 0)),
            contradictions_count=len(contradictions),
            unresolved_gaps_count=len(missing) + len(questions),
            source_analyses_json=json.dumps(risk_synthesis.get("specialist_scores") or {}),
            evidence_availability_json=json.dumps(matrix),
            gaps_and_contradictions_json=json.dumps(
                {
                    "counts": gap_counts,
                    "contradictions": contradictions,
                    "category_normalization_differences": norm_diffs,
                    "missing_evidence": missing,
                    "unresolved_questions": questions,
                }
            ),
            timeline_json=json.dumps(timeline),
            risk_synthesis_json=json.dumps(risk_synthesis),
            structured_report_json=json.dumps(structured),
            markdown_content=md_text,
            orchestrator_handoff_json=json.dumps(handoff),
            workflow_trace_json=json.dumps(state.get("node_trace") or []),
            execution_log_id=exec_log.id,
            created_at=report_generated_at,
        )
        db.add(analysis_row)
        db.flush()

        # 4. Persist queryable consolidated item children
        for item in classified:
            db.add(
                ClassificationConsolidatedItem(
                    item_code=item["item_code"],
                    analysis_id=analysis_row.id,
                    source_agent=item["source_agent"],
                    source_finding_ids_json=json.dumps(item.get("source_finding_ids") or []),
                    evidence_tier=item["evidence_tier"],
                    confidence_label=item["confidence_label"],
                    verification_status=item["verification_status"],
                    factual_verification_status=item["factual_verification_status"],
                    title=item["title"],
                    description=item["description"],
                    related_complaints_json=json.dumps(item.get("related_complaints") or []),
                    related_cases_json=json.dumps(item.get("related_cases") or []),
                    masked_indicators_json=json.dumps(item.get("masked_indicators") or []),
                    provenance_json=json.dumps(item.get("provenance_chain") or []),
                    specialist_differences_json=json.dumps(item.get("specialist_differences")),
                )
            )

        record_audit_event(
            db=db,
            actor_context=actor_context
            or {"badge_number": "TN-CCW-4092", "role": "Senior Investigating Officer"},
            action="GENERATE_CLASSIFICATION_REPORT",
            resource_type="classification_report_analysis",
            resource_id=report_code,
            detail=(
                f"Analysis={analysis_row.analysis_code}, Consolidated={len(classified)}, "
                f"Risk={synth_level}({synth_score}), Mode={PROCESSING_MODE}"
            ),
            ip_address=ip_address,
        )
        created_holder["row"] = analysis_row
        return {
            "persisted": True,
            "analysis_code": analysis_row.analysis_code,
            "report_code": report_code,
            "consolidated_items": len(classified),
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
                "priority": c.priority,
                "loss_amount_inr": float(c.loss_amount_inr or 0.0),
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in complaints
        ],
        "cases_snapshot": [
            {
                "id": k.id,
                "case_code": k.case_code,
                "category": k.category,
                "district": k.district,
                "created_at": k.created_at.isoformat() if k.created_at else None,
            }
            for k in cases
        ],
        "evidence_records_snapshot": [
            {
                "evidence_code": ev.evidence_code,
                "case_id": ev.case_id,
                "case_code": cases_by_id[ev.case_id].case_code
                if ev.case_id in cases_by_id
                else None,
                "artifact_name": ev.artifact_name,
                "artifact_type": ev.artifact_type,
                "sha256_hash": ev.sha256_hash,
                "storage_path": ev.storage_path,
                "collected_by": ev.collected_by,
                "collected_at": ev.collected_at.isoformat() if ev.collected_at else None,
            }
            for ev in evidence_rows
        ],
        "complaint_analyses_snapshot": [
            {
                "analysis_code": a.analysis_code,
                "complaint_id": a.complaint_id,
                "predicted_category": a.predicted_category,
                "rule_match_strength": a.rule_match_strength,
                "rule_strength_label": a.rule_strength_label,
                "is_calibrated_confidence": a.is_calibrated_confidence,
                "classification_method": a.classification_method,
                "classification_explanation": a.classification_explanation,
                "classification_evidence": json.loads(a.classification_evidence_json or "[]"),
                "missing_information": json.loads(a.missing_information_json or "[]"),
                "preliminary_risk_level": a.preliminary_risk_level,
                "preliminary_risk_score": a.preliminary_risk_score,
                "intelligence_summary": a.intelligence_summary,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in ci_rows
        ],
        "threat_analyses_snapshot": (
            [
                {
                    "analysis_code": latest_ti.analysis_code,
                    "preliminary_risk_level": latest_ti.preliminary_threat_level,
                    "overall_risk_score": latest_ti.overall_risk_score,
                    "normalized_indicators": json.loads(
                        getattr(latest_ti, "normalized_indicators_json", "[]") or "[]"
                    ),
                    "created_at": latest_ti.created_at.isoformat() if latest_ti.created_at else None,
                }
            ]
            if ti_in_scope
            else []
        ),
        "threat_findings_snapshot": [
            {
                "finding_id": tf.finding_id,
                "analysis_code": latest_ti.analysis_code if latest_ti else "",
                "finding_type": tf.finding_type,
                "title": tf.title,
                "description": tf.description,
                "related_complaints": json.loads(tf.related_complaints_json or "[]"),
                "related_cases": json.loads(tf.related_cases_json or "[]"),
                "related_indicators": json.loads(tf.related_indicators_json or "[]"),
                "supporting_evidence": json.loads(tf.supporting_evidence_json or "[]"),
                "preliminary_risk_level": tf.preliminary_risk_level,
                "risk_score": tf.risk_score,
                "detection_method": tf.detection_method,
                "verification_status": tf.verification_status,
                "recommended_action": tf.recommended_action,
                "created_at": tf.created_at.isoformat() if tf.created_at else None,
            }
            for tf in ti_findings
        ],
        "website_analyses_snapshot": (
            [
                {
                    "analysis_code": latest_wi.analysis_code,
                    "preliminary_risk_level": latest_wi.preliminary_risk_level,
                    "overall_risk_score": latest_wi.overall_risk_score,
                    "created_at": latest_wi.created_at.isoformat() if latest_wi.created_at else None,
                }
            ]
            if wi_in_scope
            else []
        ),
        "website_findings_snapshot": [
            {
                "finding_id": wf.finding_id,
                "analysis_code": latest_wi.analysis_code if latest_wi else "",
                "finding_type": wf.finding_type,
                "domain": wf.domain,
                "title": wf.title,
                "description": wf.description,
                "evidence_type": wf.evidence_type,
                "related_complaints": json.loads(wf.related_complaints_json or "[]"),
                "related_cases": json.loads(wf.related_cases_json or "[]"),
                "supporting_evidence": json.loads(wf.supporting_evidence_json or "[]"),
                "preliminary_risk_level": wf.preliminary_risk_level,
                "risk_score": wf.risk_score,
                "detection_method": wf.detection_method,
                "verification_status": wf.verification_status,
                "recommended_action": wf.recommended_action,
                "created_at": wf.created_at.isoformat() if wf.created_at else None,
            }
            for wf in wi_findings
        ],
        "payment_analyses_snapshot": (
            [
                {
                    "analysis_code": latest_pi.analysis_code,
                    "preliminary_risk_level": latest_pi.preliminary_risk_level,
                    "overall_risk_score": latest_pi.overall_risk_score,
                    "normalized_payments": json.loads(latest_pi.normalized_payments_json or "[]"),
                    "created_at": latest_pi.created_at.isoformat() if latest_pi.created_at else None,
                }
            ]
            if pi_in_scope
            else []
        ),
        "payment_findings_snapshot": [
            {
                "finding_id": pf.finding_id,
                "analysis_code": latest_pi.analysis_code if latest_pi else "",
                "finding_type": pf.finding_type,
                "evidence_type": pf.evidence_type,
                "identifier_type": pf.identifier_type,
                "masked_identifier": pf.masked_identifier,
                "title": pf.title,
                "description": pf.description,
                "related_complaints": json.loads(pf.related_complaints_json or "[]"),
                "related_cases": json.loads(pf.related_cases_json or "[]"),
                "related_indicators": json.loads(pf.related_indicators_json or "[]"),
                "supporting_evidence": json.loads(pf.supporting_evidence_json or "[]"),
                "preliminary_risk_level": pf.preliminary_risk_level,
                "risk_score": pf.risk_score,
                "detection_method": pf.detection_method,
                "verification_status": pf.verification_status,
                "recommended_action": pf.recommended_action,
                "created_at": pf.created_at.isoformat() if pf.created_at else None,
            }
            for pf in pi_findings
        ],
        "report_category": report_category,
        "include_markdown": include_markdown,
        "pending_report_code": pending_report_code,
        "report_generated_at": report_generated_at.isoformat(),
    }

    try:
        final_state = classification_reporting_graph.invoke(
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
                "No complaints or cases available to compile report."
            ]
            exec_log.status = "Failed"
            exec_log.completed_at = completed_at
            exec_log.duration_ms = duration_ms
            exec_log.error_detail = "; ".join(errors)
            exec_log.message = "Classification & Reporting validation failed."
            exec_log.workflow_trace_json = json.dumps(final_trace)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="; ".join(errors),
            )

        analysis_row = created_holder["row"]
        analysis_row.workflow_trace_json = json.dumps(final_trace)

        exec_log.status = "Completed"
        exec_log.completed_at = completed_at
        exec_log.duration_ms = duration_ms
        exec_log.execution_mode = final_state.get("processing_mode", PROCESSING_MODE)
        exec_log.workflow_trace_json = json.dumps(final_trace)
        exec_log.message = (
            f"Generated report {analysis_row.report_code} ({analysis_row.overall_classification}, "
            f"{analysis_row.preliminary_risk_level})."
        )
        db.commit()
        db.refresh(analysis_row)

        return _serialize_report_analysis(
            db, analysis_row, already_generated=False, workflow_trace=final_trace
        )
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        logger.error("Classification & Reporting workflow failed", exc_info=exc)
        failed_trace = list(trace_collector)
        failed_trace.append(
            {
                "step_order": len(failed_trace) + 1,
                "node": "workflow_execution",
                "outcome": "failed",
                "status": "failed",
                "executed_at": utc_now().isoformat(),
                "detail": "Workflow execution failed cleanly without partial persistence.",
            }
        )
        log_row = db.get(AIAgentExecutionLog, exec_log.id)
        if log_row:
            log_row.status = "Failed"
            log_row.completed_at = utc_now()
            log_row.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            log_row.error_detail = str(exc)
            log_row.message = "Classification & Reporting workflow execution failed."
            log_row.workflow_trace_json = json.dumps(failed_trace)
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Classification & Reporting workflow execution failed.",
        ) from exc


def get_classification_results(
    db: Session, limit: int = 20, offset: int = 0
) -> PaginatedClassificationResultsResponse:
    rows = list(
        db.scalars(
            select(ClassificationReportAnalysis).order_by(ClassificationReportAnalysis.id.desc())
        ).all()
    )
    return PaginatedClassificationResultsResponse(
        items=[_serialize_report_analysis(db, r, already_generated=True) for r in rows[offset : offset + limit]],
        total=len(rows),
        limit=limit,
        offset=offset,
    )


def get_classification_result_for_target(
    db: Session, target_identifier: str
) -> ClassificationReportResultResponse:
    repo = CyberPatrolRepository(db)
    case_obj = repo.get_investigation(target_identifier)
    comp_obj = repo.get_complaint(target_identifier) if not case_obj else None

    if not case_obj and not comp_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case or complaint '{target_identifier}' not found.",
        )

    rows = list(
        db.scalars(
            select(ClassificationReportAnalysis).order_by(ClassificationReportAnalysis.id.desc())
        ).all()
    )
    for row in rows:
        struct = json.loads(row.structured_report_json or "{}")
        exec_sum = struct.get("executive_summary") or {}
        if case_obj and (row.case_id == case_obj.id or case_obj.case_code in (exec_sum.get("cases_in_scope") or [])):
            return _serialize_report_analysis(db, row, already_generated=True)
        if comp_obj and comp_obj.complaint_code in (exec_sum.get("complaint_codes") or []):
            return _serialize_report_analysis(db, row, already_generated=True)

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"No consolidated classification report found for '{target_identifier}'. Generate report first.",
    )


def get_classification_report_by_code(
    db: Session, report_code: str
) -> ClassificationReportResultResponse:
    row = db.scalar(
        select(ClassificationReportAnalysis).where(
            ClassificationReportAnalysis.report_code == report_code
        )
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Consolidated report '{report_code}' not found.",
        )
    return _serialize_report_analysis(db, row, already_generated=True)


def get_classification_reporting_status(db: Session) -> ClassificationReportingStatusResponse:
    agent_def = next(a for a in SIX_AGENT_DEFINITIONS if a["agent_id"] == AGENT_ID)
    latest_log = db.scalar(
        select(AIAgentExecutionLog)
        .where(AIAgentExecutionLog.agent_name == AGENT_NAME)
        .order_by(AIAgentExecutionLog.id.desc())
        .limit(1)
    )
    llm_status = get_llm_provider("classification_reporting").get_status().model_dump()
    return ClassificationReportingStatusResponse(
        agent_id=agent_def["agent_id"],
        agent_name=agent_def["name"],
        role=agent_def["role"],
        status=latest_log.status if latest_log else "Idle",
        execution_mode=agent_def["execution_mode"],
        llm_provider=llm_status,
        workflow_nodes=CLASSIFICATION_REPORTING_WORKFLOW_NODES,
        latest_execution=latest_log,
    )
