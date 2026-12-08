import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.agents.payment_intelligence.graph import (
    PAYMENT_INTELLIGENCE_WORKFLOW_NODES,
    payment_intelligence_graph,
)
from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.core.logging import logger
from app.database.base import utc_now
from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ExtractedIndicator,
    InvestigationCase,
    PaymentEvidenceRecord,
    PaymentIdentifier,
    PaymentIntelligenceAnalysis,
    PaymentIntelligenceFinding,
    PaymentOfficerReview,
    RiskAssessment,
    WebsiteInspection,
)
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    NormalizedPaymentObservation,
    PaginatedPaymentCorrelationsResponse,
    PaginatedPaymentEvidenceResponse,
    PaginatedPaymentFindingsResponse,
    PaginatedPaymentResultsResponse,
    PaymentCorrelationItem,
    PaymentEvidenceItem,
    PaymentFindingItem,
    PaymentFraudPatternItem,
    PaymentIntelligenceResultResponse,
    PaymentIntelligenceStatusResponse,
    PaymentOfficerReviewRequest,
    PaymentOfficerReviewResponse,
)
from app.services.audit_service import record_audit_event
from app.services.llm_provider import get_llm_provider
from app.services.threat_intelligence_service import _resolve_scope_complaints

AGENT_ID = "agent-5"
AGENT_NAME = "Payment Intelligence & Risk"
PROCESSING_MODE = "deterministic_passive"
PAYMENT_INDICATOR_TYPES = (
    "UPI ID",
    "Bank Account",
    "IFSC Code",
    "Transaction ID",
    "Payment Link",
    "QR Payment Reference",
    "Wallet Reference",
    "Crypto Wallet",
    "Gift Card Reference",
)


def _compute_payment_fingerprint(
    complaints: List[Complaint],
    stored_indicators: List[ExtractedIndicator],
    stored_payments: List[PaymentIdentifier],
    stored_inspections: Optional[List[WebsiteInspection]] = None,
    payment_identifiers: Optional[List[Dict[str, str]]] = None,
) -> str:
    payload = json.dumps(
        {
            "processing_mode": PROCESSING_MODE,
            "direct_inputs": sorted(
                (p["identifier_type"].strip(), p["value"].strip())
                for p in (payment_identifiers or [])
                if p.get("value")
            ),
            "complaints": [
                {
                    "id": c.id,
                    "complaint_code": c.complaint_code,
                    "case_id": c.case_id,
                    "district": c.district,
                    "category": c.category,
                    "loss_amount_inr": round(float(c.loss_amount_inr or 0.0), 2),
                    "summary": c.summary,
                    "suspect_upi": c.suspect_upi or "",
                }
                for c in sorted(complaints, key=lambda r: r.id)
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
                for i in sorted(stored_indicators, key=lambda r: r.id)
            ],
            "payments": [
                {
                    "id": p.id,
                    "case_id": p.case_id,
                    "identifier_type": p.identifier_type,
                    "masked_identifier": p.masked_identifier,
                    "freeze_status": p.freeze_status,
                }
                for p in sorted(stored_payments, key=lambda r: r.id)
            ],
            "website_inspections": [
                {
                    "id": w.id,
                    "inspection_code": w.inspection_code,
                    "inspection_status": w.inspection_status,
                    "canonical_domain": w.canonical_domain,
                    "screenshot_evidence_code": w.screenshot_evidence_code or "",
                }
                for w in sorted((stored_inspections or []), key=lambda r: r.id)
            ],
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _serialize_review(row: PaymentOfficerReview) -> Dict[str, Any]:
    return {
        "review_code": row.review_code,
        "analysis_code": row.analysis_code,
        "finding_code": row.finding_code,
        "decision": row.decision,
        "verification_status": row.verification_status,
        "original_finding": json.loads(row.original_finding_snapshot_json or "{}"),
        "modified_risk_level": row.modified_risk_level,
        "modified_classification": row.modified_classification,
        "officer_remarks": row.officer_remarks,
        "reviewer_badge": row.reviewer_badge,
        "reviewer_role": row.reviewer_role,
        "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
    }


def _serialize_evidence(row: PaymentEvidenceRecord, analysis_code: Optional[str] = None) -> PaymentEvidenceItem:
    return PaymentEvidenceItem(
        evidence_code=row.evidence_code,
        analysis_code=analysis_code,
        source_type=row.source_type,
        evidence_tier=row.evidence_tier,
        payment_mode=row.payment_mode,
        identifier_type=row.identifier_type,
        masked_identifier=row.masked_identifier,
        normalized_hash=row.normalized_hash,
        gateway_domain=row.gateway_domain,
        source_url_defanged=row.source_url_defanged,
        screenshot_evidence_code=row.screenshot_evidence_code,
        complaint_id=row.complaint_id,
        case_id=row.case_id,
        website_inspection_id=row.website_inspection_id,
        extracted_at=row.extracted_at,
        metadata=json.loads(row.metadata_json or "{}"),
    )


def _serialize_finding(
    row: PaymentIntelligenceFinding,
    reviews: Optional[List[PaymentOfficerReview]] = None,
) -> PaymentFindingItem:
    hist = [_serialize_review(r) for r in (reviews or [])]
    latest = hist[0] if hist else None
    human_status = (
        latest["verification_status"]
        if latest
        else ("Demo Reference Only" if row.evidence_type == "demo_reference" else "Pending Officer Verification")
    )
    return PaymentFindingItem(
        finding_id=row.finding_id,
        finding_type=row.finding_type,
        evidence_type=row.evidence_type,
        identifier_type=row.identifier_type,
        masked_identifier=row.masked_identifier,
        title=row.title,
        description=row.description,
        related_complaints=json.loads(row.related_complaints_json or "[]"),
        related_cases=json.loads(row.related_cases_json or "[]"),
        related_indicators=json.loads(row.related_indicators_json or "[]"),
        supporting_evidence=json.loads(row.supporting_evidence_json or "[]"),
        total_reported_loss_inr=float(row.total_reported_loss_inr or 0.0),
        preliminary_risk_level=row.preliminary_risk_level,
        risk_score=row.risk_score,
        risk_explanation=row.risk_explanation,
        detection_method=row.detection_method,
        verification_status=row.verification_status,
        human_verification_status=human_status,
        latest_review=latest,
        review_history=hist,
        recommended_action=row.recommended_action,
        created_at=row.created_at.isoformat() if row.created_at else None,
    )


def _serialize_analysis(
    db: Session,
    analysis: PaymentIntelligenceAnalysis,
    already_analyzed: bool = False,
    workflow_trace: Optional[List[Dict[str, Any]]] = None,
) -> PaymentIntelligenceResultResponse:
    exec_log = (
        db.get(AIAgentExecutionLog, analysis.execution_log_id)
        if analysis.execution_log_id
        else None
    )
    llm_status = get_llm_provider("payment_intelligence").get_status().model_dump()
    persisted_trace = json.loads(analysis.workflow_trace_json or "[]")
    effective_trace = workflow_trace if workflow_trace is not None else persisted_trace

    finding_rows = list(
        db.scalars(
            select(PaymentIntelligenceFinding)
            .where(PaymentIntelligenceFinding.analysis_id == analysis.id)
            .order_by(PaymentIntelligenceFinding.id.asc())
        ).all()
    )
    finding_db_ids = [r.id for r in finding_rows]
    reviews_by_finding: Dict[int, List[PaymentOfficerReview]] = {}
    if finding_db_ids:
        for rev in db.scalars(
            select(PaymentOfficerReview)
            .where(PaymentOfficerReview.finding_db_id.in_(finding_db_ids))
            .order_by(PaymentOfficerReview.id.desc())
        ).all():
            reviews_by_finding.setdefault(rev.finding_db_id, []).append(rev)

    evidence_rows = list(
        db.scalars(
            select(PaymentEvidenceRecord)
            .where(PaymentEvidenceRecord.analysis_id == analysis.id)
            .order_by(PaymentEvidenceRecord.id.asc())
        ).all()
    )

    norm_items = [
        NormalizedPaymentObservation(**p)
        for p in json.loads(analysis.normalized_payments_json or "[]")
    ]
    matchable_cnt = sum(1 for p in norm_items if p.correlation_eligible)
    masked_cnt = sum(1 for p in norm_items if p.is_masked)
    branch_cnt = sum(1 for p in norm_items if p.is_branch_only)
    demo_cnt = sum(1 for p in norm_items if p.is_demo_record)
    handoff = json.loads(analysis.orchestrator_handoff_json or "{}")
    web_profiles = handoff.get("website_payment_profiles") or []

    return PaymentIntelligenceResultResponse(
        analysis_code=analysis.analysis_code,
        already_analyzed=already_analyzed,
        processing_mode=analysis.processing_mode,
        llm_provider_status=llm_status,
        total_complaints_analyzed=analysis.total_complaints_analyzed,
        total_identifiers_normalized=analysis.total_identifiers_normalized,
        matchable_identifiers_count=matchable_cnt,
        masked_identifiers_count=masked_cnt,
        branch_only_ifsc_count=branch_cnt,
        demo_identifiers_count=demo_cnt,
        correlation_count=analysis.correlation_count,
        finding_count=analysis.finding_count,
        total_linked_loss_inr=float(analysis.total_linked_loss_inr or 0.0),
        normalized_payments=norm_items,
        website_payment_profiles=web_profiles,
        evidence_records=[_serialize_evidence(ev, analysis.analysis_code) for ev in evidence_rows],
        passive_intel_summary=json.loads(analysis.passive_intel_summary_json or "{}"),
        correlations=[
            PaymentCorrelationItem(**c)
            for c in json.loads(analysis.correlations_json or "[]")
        ],
        fraud_patterns=[
            PaymentFraudPatternItem(**p)
            for p in json.loads(analysis.fraud_patterns_json or "[]")
        ],
        risk_assessment=json.loads(analysis.risk_assessment_json or "{}"),
        findings=[_serialize_finding(r, reviews_by_finding.get(r.id)) for r in finding_rows],
        orchestrator_handoff=handoff,
        workflow_trace=effective_trace,
        execution_log=exec_log,
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
    )


def run_payment_intelligence_analysis(
    db: Session,
    complaint_ids: Optional[List[str]] = None,
    case_ids: Optional[List[str]] = None,
    website_inspection_codes: Optional[List[str]] = None,
    payment_identifiers: Optional[List[Dict[str, str]]] = None,
    force_reanalyze: bool = False,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> PaymentIntelligenceResultResponse:
    """Execute the 8-node offline Payment Intelligence & Risk workflow and persist results."""
    running_log = db.scalar(
        select(AIAgentExecutionLog).where(
            AIAgentExecutionLog.agent_name == AGENT_NAME,
            AIAgentExecutionLog.status == "Running",
        )
    )
    if running_log:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Payment Intelligence analysis is already running ({running_log.log_code}).",
        )

    if (payment_identifiers or website_inspection_codes) and complaint_ids is None and case_ids is None:
        complaints: List[Complaint] = []
    else:
        complaints = _resolve_scope_complaints(db, complaint_ids=complaint_ids, case_ids=case_ids)

    selected_comp_ids = [c.id for c in complaints]
    linked_case_ids = sorted({c.case_id for c in complaints if c.case_id is not None})

    stored_indicators: List[ExtractedIndicator] = []
    stored_payments: List[PaymentIdentifier] = []
    stored_inspections: List[WebsiteInspection] = []
    cases_by_id: Dict[int, InvestigationCase] = {}

    if selected_comp_ids:
        if complaint_ids is None and case_ids is None:
            stored_indicators = list(
                db.scalars(
                    select(ExtractedIndicator)
                    .where(ExtractedIndicator.indicator_type.in_(PAYMENT_INDICATOR_TYPES))
                    .order_by(ExtractedIndicator.id.asc())
                ).all()
            )
            stored_payments = list(
                db.scalars(select(PaymentIdentifier).order_by(PaymentIdentifier.id.asc())).all()
            )
            if not website_inspection_codes:
                stored_inspections = list(
                    db.scalars(
                        select(WebsiteInspection)
                        .where(WebsiteInspection.inspection_status == "completed")
                        .order_by(WebsiteInspection.id.asc())
                    ).all()
                )
        else:
            ind_filter = and_(
                ExtractedIndicator.indicator_type.in_(PAYMENT_INDICATOR_TYPES),
                ExtractedIndicator.complaint_id.in_(selected_comp_ids),
            )
            if linked_case_ids:
                ind_filter = and_(
                    ExtractedIndicator.indicator_type.in_(PAYMENT_INDICATOR_TYPES),
                    or_(
                        ExtractedIndicator.complaint_id.in_(selected_comp_ids),
                        and_(
                            ExtractedIndicator.complaint_id.is_(None),
                            ExtractedIndicator.case_id.in_(linked_case_ids),
                        ),
                    ),
                )
            stored_indicators = list(
                db.scalars(
                    select(ExtractedIndicator)
                    .where(ind_filter)
                    .order_by(ExtractedIndicator.id.asc())
                ).all()
            )
            if linked_case_ids:
                stored_payments = list(
                    db.scalars(
                        select(PaymentIdentifier)
                        .where(PaymentIdentifier.case_id.in_(linked_case_ids))
                        .order_by(PaymentIdentifier.id.asc())
                    ).all()
                )
            if not website_inspection_codes:
                insp_conds = [WebsiteInspection.complaint_id.in_(selected_comp_ids)]
                if linked_case_ids:
                    insp_conds.append(WebsiteInspection.case_id.in_(linked_case_ids))
                stored_inspections = list(
                    db.scalars(
                        select(WebsiteInspection)
                        .where(
                            WebsiteInspection.inspection_status == "completed",
                            or_(*insp_conds),
                        )
                        .order_by(WebsiteInspection.id.asc())
                    ).all()
                )
    elif payment_identifiers:
        stored_payments = list(
            db.scalars(select(PaymentIdentifier).order_by(PaymentIdentifier.id.asc())).all()
        )

    if website_inspection_codes:
        stored_inspections = list(
            db.scalars(
                select(WebsiteInspection)
                .where(WebsiteInspection.inspection_code.in_(website_inspection_codes))
                .order_by(WebsiteInspection.id.asc())
            ).all()
        )

    all_case_ids = sorted(
        set(linked_case_ids)
        | {i.case_id for i in stored_indicators if i.case_id is not None}
        | {p.case_id for p in stored_payments if p.case_id is not None}
        | {w.case_id for w in stored_inspections if w.case_id is not None}
    )
    if all_case_ids:
        for k in db.scalars(
            select(InvestigationCase).where(InvestigationCase.id.in_(all_case_ids))
        ).all():
            cases_by_id[k.id] = k

    has_any_scope = bool(
        selected_comp_ids
        or (payment_identifiers and len(payment_identifiers) > 0)
        or len(stored_inspections) > 0
    )
    fingerprint = _compute_payment_fingerprint(
        complaints,
        stored_indicators,
        stored_payments,
        stored_inspections=stored_inspections,
        payment_identifiers=payment_identifiers,
    )

    if has_any_scope and not force_reanalyze:
        existing = db.scalar(
            select(PaymentIntelligenceAnalysis)
            .where(PaymentIntelligenceAnalysis.input_fingerprint == fingerprint)
            .order_by(PaymentIntelligenceAnalysis.id.desc())
            .limit(1)
        )
        if existing:
            return _serialize_analysis(db, existing, already_analyzed=True)

    started_at = utc_now()
    start_perf = time.perf_counter()
    trace_collector: List[Dict[str, Any]] = []

    exec_log = AIAgentExecutionLog(
        log_code=f"LOG-{uuid.uuid4().hex[:8].upper()}",
        agent_id=AGENT_ID,
        agent_name=AGENT_NAME,
        execution_mode=PROCESSING_MODE,
        status="Running",
        current_task=f"Analysing payment identifiers across {len(complaints)} complaint(s)",
        duration_ms=0,
        message="LangGraph Payment Intelligence & Risk workflow started.",
        started_at=started_at,
        executed_at=started_at,
    )
    db.add(exec_log)
    db.commit()
    db.refresh(exec_log)

    created_holder: Dict[str, PaymentIntelligenceAnalysis] = {}

    def _persist_in_tx(state: Dict[str, Any]) -> Dict[str, Any]:
        normalized_payments = state.get("normalized_payments") or []
        correlations = state.get("payment_correlations") or []
        patterns = state.get("fraud_patterns") or []
        passive_summary = state.get("passive_intel_summary") or {}
        overall_risk = state.get("overall_risk_assessment") or {}
        findings = state.get("findings") or []
        handoff = state.get("orchestrator_handoff") or {}

        # Deduplicate complaint IDs referenced in exact correlations before computing total linked loss
        correlated_comp_ids = sorted(
            {cid for corr in correlations for cid in (corr.get("complaint_ids") or [])}
        )
        comp_loss_map = {c.id: float(c.loss_amount_inr or 0.0) for c in complaints}
        total_linked_loss = round(sum(comp_loss_map.get(cid, 0.0) for cid in correlated_comp_ids), 2)

        # 1. Sync non-demo PaymentIdentifier rows safely (never overwrite "Sample" demo rows)
        payment_row_id_by_masked: Dict[str, int] = {}
        case_scores: Dict[int, int] = {}

        for corr in correlations:
            for code in corr.get("complaint_codes") or []:
                comp_match = next((c for c in complaints if c.complaint_code == code and c.case_id), None)
                if comp_match and comp_match.case_id:
                    cid_val = comp_match.case_id
                    prev = case_scores.get(cid_val, 0)
                    if overall_risk.get("risk_score", 0) > prev:
                        case_scores[cid_val] = int(overall_risk.get("risk_score", 0))

                    existing_pay = db.scalar(
                        select(PaymentIdentifier).where(
                            PaymentIdentifier.case_id == cid_val,
                            PaymentIdentifier.identifier_type == corr["identifier_type"],
                            PaymentIdentifier.masked_identifier == corr["masked_identifier"],
                        )
                    )
                    if existing_pay is None:
                        new_pay = PaymentIdentifier(
                            case_id=cid_val,
                            identifier_type=corr["identifier_type"],
                            masked_identifier=corr["masked_identifier"],
                            psp_provider=(corr.get("psp_handles") or [None])[0],
                            linked_complaints_count=int(corr["complaint_count"]),
                            estimated_inflow_inr=float(corr["cumulative_reported_loss_inr"]),
                            freeze_status="Unverified Reported Loss Only — Passive Baseline",
                            risk_score=int(overall_risk.get("risk_score", 0)),
                        )
                        db.add(new_pay)
                        db.flush()
                        payment_row_id_by_masked.setdefault(corr["masked_identifier"], new_pay.id)
                    else:
                        if "sample" not in (existing_pay.freeze_status or "").lower():
                            existing_pay.linked_complaints_count = int(corr["complaint_count"])
                            existing_pay.estimated_inflow_inr = float(corr["cumulative_reported_loss_inr"])
                            existing_pay.freeze_status = "Unverified Reported Loss Only — Passive Baseline"
                            existing_pay.risk_score = int(overall_risk.get("risk_score", 0))
                        payment_row_id_by_masked.setdefault(corr["masked_identifier"], existing_pay.id)

        # Also update RiskAssessment for cases with non-demo canonical payment identifiers
        for item in normalized_payments:
            if not item.get("is_demo_record") and item.get("correlation_eligible") and item.get("case_id"):
                cid_val = int(item["case_id"])
                if cid_val not in case_scores:
                    case_scores[cid_val] = int(overall_risk.get("risk_score", 0))

        # 2. Upsert RiskAssessment for linked cases
        for cid_val, score_val in case_scores.items():
            lvl = (
                "Critical"
                if score_val >= 80
                else ("High" if score_val >= 55 else ("Medium" if score_val >= 25 else "Low"))
            )
            ra = db.scalar(
                select(RiskAssessment).where(
                    RiskAssessment.case_id == cid_val,
                    RiskAssessment.assessed_by == AGENT_NAME,
                )
            )
            rationale = (
                f"Preliminary passive payment risk {score_val}/100 ({lvl}). "
                "External bank/NPCI verification unavailable; requires investigator review."
            )
            if ra is None:
                db.add(
                    RiskAssessment(
                        case_id=cid_val,
                        overall_score=score_val,
                        risk_level=lvl,
                        payment_signal_score=score_val,
                        rationale=rationale,
                        assessed_by=AGENT_NAME,
                    )
                )
            else:
                ra.overall_score = score_val
                ra.risk_level = lvl
                ra.payment_signal_score = score_val
                ra.rationale = rationale

        # 3. Persist PaymentIntelligenceAnalysis snapshot
        handoff_to_save = {
            **handoff,
            "website_payment_profiles": state.get("website_payment_profiles") or [],
        }
        analysis_row = PaymentIntelligenceAnalysis(
            analysis_code=f"PIA-{uuid.uuid4().hex[:8].upper()}",
            input_fingerprint=fingerprint,
            processing_mode=state.get("processing_mode", PROCESSING_MODE),
            total_complaints_analyzed=len(complaints),
            total_identifiers_normalized=len(normalized_payments),
            correlation_count=len(correlations),
            finding_count=len(findings),
            total_linked_loss_inr=total_linked_loss,
            preliminary_risk_level=overall_risk.get("preliminary_risk_level", "Low"),
            overall_risk_score=int(overall_risk.get("risk_score", 0)),
            normalized_payments_json=json.dumps(normalized_payments),
            passive_intel_summary_json=json.dumps(passive_summary),
            correlations_json=json.dumps(correlations),
            fraud_patterns_json=json.dumps(patterns),
            risk_assessment_json=json.dumps(overall_risk),
            orchestrator_handoff_json=json.dumps(handoff_to_save),
            workflow_trace_json=json.dumps(state.get("node_trace") or []),
            execution_log_id=exec_log.id,
        )
        db.add(analysis_row)
        db.flush()

        # 3b. Persist traceable PaymentEvidenceRecord provenance rows
        for item in normalized_payments:
            if item.get("is_demo_record"):
                continue
            db.add(
                PaymentEvidenceRecord(
                    evidence_code=f"PEVD-{uuid.uuid4().hex[:8].upper()}",
                    analysis_id=analysis_row.id,
                    payment_identifier_id=payment_row_id_by_masked.get(item["masked_value"]),
                    complaint_id=item.get("complaint_id"),
                    case_id=item.get("case_id"),
                    website_inspection_id=item.get("website_inspection_id"),
                    source_type=item.get("record_origin") or "unknown",
                    evidence_tier=item.get("evidence_tier") or "Observed",
                    payment_mode=item.get("payment_mode") or item["identifier_type"],
                    identifier_type=item["identifier_type"],
                    masked_identifier=item["masked_value"],
                    normalized_hash=item.get("normalized_hash") or "",
                    gateway_domain=item.get("bank_prefix") if item["identifier_type"] in {"Payment Link", "Payment Gateway"} else None,
                    source_url_defanged=item.get("source_url_defanged"),
                    screenshot_evidence_code=item.get("screenshot_evidence_code"),
                    extracted_at=utc_now(),
                    metadata_json=json.dumps(
                        {
                            "extraction_method": item.get("extraction_method"),
                            "matching_status": item.get("matching_status"),
                            "website_inspection_code": item.get("website_inspection_code"),
                            "provenance_count": len(item.get("provenance_sources") or []),
                        }
                    ),
                )
            )

        # 4. Persist PaymentIntelligenceFinding children
        for f in findings:
            db.add(
                PaymentIntelligenceFinding(
                    finding_id=f["finding_id"],
                    analysis_id=analysis_row.id,
                    payment_identifier_id=payment_row_id_by_masked.get(f["masked_identifier"]),
                    finding_type=f["finding_type"],
                    evidence_type=f["evidence_type"],
                    identifier_type=f["identifier_type"],
                    masked_identifier=f["masked_identifier"],
                    title=f["title"],
                    description=f["description"],
                    related_complaints_json=json.dumps(f.get("related_complaints") or []),
                    related_cases_json=json.dumps(f.get("related_cases") or []),
                    related_indicators_json=json.dumps(f.get("related_indicators") or []),
                    supporting_evidence_json=json.dumps(f.get("supporting_evidence") or []),
                    total_reported_loss_inr=float(f.get("total_reported_loss_inr") or 0.0),
                    preliminary_risk_level=f["preliminary_risk_level"],
                    risk_score=int(f["risk_score"]),
                    risk_explanation=f.get("risk_explanation", ""),
                    detection_method=f["detection_method"],
                    verification_status=f["verification_status"],
                    recommended_action=f.get("recommended_action", ""),
                )
            )

        record_audit_event(
            db=db,
            actor_context=actor_context
            or {"badge_number": "TN-CCW-4092", "role": "Senior Investigating Officer"},
            action="ANALYZE_PAYMENT_INTELLIGENCE",
            resource_type="payment_intelligence_analysis",
            resource_id=analysis_row.analysis_code,
            detail=(
                f"Identifiers={len(normalized_payments)}, Correlations={len(correlations)}, "
                f"Findings={len(findings)}, Mode={PROCESSING_MODE}"
            ),
            ip_address=ip_address,
        )
        created_holder["row"] = analysis_row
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
                "loss_amount_inr": float(c.loss_amount_inr or 0.0),
                "summary": c.summary,
                "suspect_upi": c.suspect_upi,
            }
            for c in complaints
        ],
        "cases_snapshot": [
            {"id": k.id, "case_code": k.case_code, "district": k.district, "category": k.category}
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
        "stored_payments_snapshot": [
            {
                "id": p.id,
                "case_id": p.case_id,
                "case_code": cases_by_id[p.case_id].case_code
                if p.case_id and p.case_id in cases_by_id
                else None,
                "identifier_type": p.identifier_type,
                "masked_identifier": p.masked_identifier,
                "freeze_status": p.freeze_status,
                "risk_score": p.risk_score,
                "is_demo_record": "sample" in (p.freeze_status or "").lower(),
            }
            for p in stored_payments
        ],
        "website_inspections_snapshot": [
            {
                "id": w.id,
                "inspection_code": w.inspection_code,
                "complaint_id": w.complaint_id,
                "complaint_code": next(
                    (c.complaint_code for c in complaints if c.id == w.complaint_id), None
                ),
                "case_id": w.case_id,
                "case_code": cases_by_id[w.case_id].case_code
                if w.case_id and w.case_id in cases_by_id
                else None,
                "canonical_domain": w.canonical_domain,
                "original_url_defanged": w.original_url_defanged,
                "final_url_defanged": w.final_url_defanged,
                "inspection_status": w.inspection_status,
                "page_title": w.page_title,
                "extracted_metadata": json.loads(w.extracted_metadata_json or "{}"),
                "dom_signals": json.loads(w.dom_signals_json or "{}"),
                "payment_modes": json.loads(w.payment_modes_json or "[]"),
                "screenshot_evidence_code": w.screenshot_evidence_code,
                "inspected_at": w.inspected_at.isoformat() if w.inspected_at else None,
            }
            for w in stored_inspections
        ],
        "raw_payment_inputs": list(payment_identifiers or []),
    }

    try:
        final_state = payment_intelligence_graph.invoke(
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
                "No eligible complaints or payment identifiers available."
            ]
            exec_log.status = "Failed"
            exec_log.completed_at = completed_at
            exec_log.duration_ms = duration_ms
            exec_log.error_detail = "; ".join(errors)
            exec_log.message = "Payment intelligence input validation failed."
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
            f"Completed offline payment analysis across {len(complaints)} complaint(s): "
            f"{len(final_state.get('payment_correlations') or [])} correlation(s), "
            f"{len(final_state.get('findings') or [])} finding(s)."
        )
        db.commit()
        db.refresh(analysis_row)

        return _serialize_analysis(
            db, analysis_row, already_analyzed=False, workflow_trace=final_trace
        )
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        logger.error("Payment Intelligence workflow failed", exc_info=exc)
        failed_trace = list(trace_collector)
        failed_trace.append(
            {
                "step_order": len(failed_trace) + 1,
                "node": "workflow_execution",
                "outcome": "failed",
                "status": "failed",
                "executed_at": utc_now().isoformat(),
                "detail": "Workflow execution failed safely (sensitive identifiers omitted).",
            }
        )
        log_row = db.get(AIAgentExecutionLog, exec_log.id)
        if log_row:
            log_row.status = "Failed"
            log_row.completed_at = utc_now()
            log_row.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            log_row.error_detail = str(exc)
            log_row.message = "Payment Intelligence workflow execution failed."
            log_row.workflow_trace_json = json.dumps(failed_trace)
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Payment Intelligence workflow execution failed.",
        ) from exc


def get_payment_results(
    db: Session, limit: int = 20, offset: int = 0
) -> PaginatedPaymentResultsResponse:
    all_rows = list(
        db.scalars(
            select(PaymentIntelligenceAnalysis).order_by(PaymentIntelligenceAnalysis.id.desc())
        ).all()
    )
    return PaginatedPaymentResultsResponse(
        items=[_serialize_analysis(db, r, already_analyzed=True) for r in all_rows[offset : offset + limit]],
        total=len(all_rows),
        limit=limit,
        offset=offset,
    )


def get_payment_results_for_complaint(
    db: Session, complaint_identifier: str
) -> PaymentIntelligenceResultResponse:
    repo = CyberPatrolRepository(db)
    complaint = repo.get_complaint(complaint_identifier)
    if not complaint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Complaint '{complaint_identifier}' not found.",
        )

    all_rows = list(
        db.scalars(
            select(PaymentIntelligenceAnalysis).order_by(PaymentIntelligenceAnalysis.id.desc())
        ).all()
    )
    for row in all_rows:
        obs_list = json.loads(row.normalized_payments_json or "[]")
        if any(o.get("complaint_code") == complaint.complaint_code for o in obs_list):
            return _serialize_analysis(db, row, already_analyzed=True)

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"No Payment Intelligence results found for complaint '{complaint.complaint_code}'. Run analyze first.",
    )


def get_payment_correlations(
    db: Session,
    analysis_code: Optional[str] = None,
    limit: int = 20,
    offset: int = 0,
) -> PaginatedPaymentCorrelationsResponse:
    row: Optional[PaymentIntelligenceAnalysis] = None
    if analysis_code:
        row = db.scalar(
            select(PaymentIntelligenceAnalysis).where(
                PaymentIntelligenceAnalysis.analysis_code == analysis_code
            )
        )
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Payment intelligence analysis '{analysis_code}' not found.",
            )
    else:
        row = db.scalar(
            select(PaymentIntelligenceAnalysis)
            .order_by(PaymentIntelligenceAnalysis.id.desc())
            .limit(1)
        )

    if not row:
        return PaginatedPaymentCorrelationsResponse(
            analysis_code=None, items=[], total=0, limit=limit, offset=offset
        )

    all_corrs = [PaymentCorrelationItem(**c) for c in json.loads(row.correlations_json or "[]")]
    return PaginatedPaymentCorrelationsResponse(
        analysis_code=row.analysis_code,
        items=all_corrs[offset : offset + limit],
        total=len(all_corrs),
        limit=limit,
        offset=offset,
    )


def get_payment_findings(
    db: Session,
    analysis_code: Optional[str] = None,
    risk_level: Optional[str] = None,
    finding_type: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedPaymentFindingsResponse:
    target: Optional[PaymentIntelligenceAnalysis] = None
    if analysis_code:
        target = db.scalar(
            select(PaymentIntelligenceAnalysis).where(
                PaymentIntelligenceAnalysis.analysis_code == analysis_code
            )
        )
        if not target:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Payment intelligence analysis '{analysis_code}' not found.",
            )
    else:
        target = db.scalar(
            select(PaymentIntelligenceAnalysis)
            .order_by(PaymentIntelligenceAnalysis.id.desc())
            .limit(1)
        )

    if not target:
        return PaginatedPaymentFindingsResponse(
            analysis_code=None, items=[], total=0, limit=limit, offset=offset
        )

    stmt = select(PaymentIntelligenceFinding).where(
        PaymentIntelligenceFinding.analysis_id == target.id
    )
    if risk_level:
        stmt = stmt.where(PaymentIntelligenceFinding.preliminary_risk_level == risk_level)
    if finding_type:
        stmt = stmt.where(PaymentIntelligenceFinding.finding_type == finding_type)

    rows = list(db.scalars(stmt.order_by(PaymentIntelligenceFinding.id.asc())).all())
    finding_ids = [r.id for r in rows]
    reviews_by_id: Dict[int, List[PaymentOfficerReview]] = {}
    if finding_ids:
        for rev in db.scalars(
            select(PaymentOfficerReview)
            .where(PaymentOfficerReview.finding_db_id.in_(finding_ids))
            .order_by(PaymentOfficerReview.id.desc())
        ).all():
            reviews_by_id.setdefault(rev.finding_db_id, []).append(rev)
    return PaginatedPaymentFindingsResponse(
        analysis_code=target.analysis_code,
        items=[_serialize_finding(r, reviews_by_id.get(r.id)) for r in rows[offset : offset + limit]],
        total=len(rows),
        limit=limit,
        offset=offset,
    )


_DECISION_STATUS_MAP = {
    "accept": "Confirmed",
    "reject": "Rejected",
    "modify": "Modified",
    "requires_further_examination": "Requires Further Examination",
    "benign_false_positive": "Benign/False Positive",
}


def review_payment_finding(
    db: Session,
    finding_code: str,
    payload: PaymentOfficerReviewRequest,
    analysis_code: Optional[str] = None,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> PaymentOfficerReviewResponse:
    """Record officer verification decision separately without overwriting original AI finding."""
    stmt = (
        select(PaymentIntelligenceFinding, PaymentIntelligenceAnalysis)
        .join(
            PaymentIntelligenceAnalysis,
            PaymentIntelligenceFinding.analysis_id == PaymentIntelligenceAnalysis.id,
        )
        .where(PaymentIntelligenceFinding.finding_id == finding_code)
    )
    if analysis_code:
        stmt = stmt.where(PaymentIntelligenceAnalysis.analysis_code == analysis_code)
    stmt = stmt.order_by(PaymentIntelligenceFinding.id.desc()).limit(1)
    pair = db.execute(stmt).first()
    if not pair:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Payment finding '{finding_code}' not found.",
        )

    finding_row, analysis_row = pair
    v_status = _DECISION_STATUS_MAP[payload.decision]
    actor = actor_context or {"badge_number": "TN-CCW-4092", "role": "Senior Investigating Officer"}
    original_snapshot = {
        "finding_id": finding_row.finding_id,
        "finding_type": finding_row.finding_type,
        "evidence_type": finding_row.evidence_type,
        "identifier_type": finding_row.identifier_type,
        "masked_identifier": finding_row.masked_identifier,
        "preliminary_risk_level": finding_row.preliminary_risk_level,
        "risk_score": finding_row.risk_score,
        "verification_status": finding_row.verification_status,
    }

    review_row = PaymentOfficerReview(
        review_code=f"PREV-{uuid.uuid4().hex[:8].upper()}",
        finding_db_id=finding_row.id,
        analysis_code=analysis_row.analysis_code,
        finding_code=finding_row.finding_id,
        decision=payload.decision,
        verification_status=v_status,
        original_finding_snapshot_json=json.dumps(original_snapshot),
        modified_risk_level=payload.modified_risk_level,
        modified_classification=payload.modified_classification,
        officer_remarks=payload.remarks or "",
        reviewer_badge=actor["badge_number"],
        reviewer_role=actor["role"],
        reviewed_at=utc_now(),
    )
    db.add(review_row)
    record_audit_event(
        db=db,
        actor_context=actor,
        action="VERIFY_PAYMENT_FINDING",
        resource_type="payment_intelligence_finding",
        resource_id=f"{analysis_row.analysis_code}:{finding_row.finding_id}",
        detail=f"Decision={payload.decision}, Status={v_status}, ReviewCode={review_row.review_code}",
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(review_row)

    return PaymentOfficerReviewResponse(
        review_code=review_row.review_code,
        analysis_code=review_row.analysis_code,
        finding_code=review_row.finding_code,
        decision=review_row.decision,
        verification_status=review_row.verification_status,
        original_finding=original_snapshot,
        modified_risk_level=review_row.modified_risk_level,
        modified_classification=review_row.modified_classification,
        officer_remarks=review_row.officer_remarks,
        reviewer_badge=review_row.reviewer_badge,
        reviewer_role=review_row.reviewer_role,
        reviewed_at=review_row.reviewed_at,
    )


def get_payment_finding_reviews(
    db: Session,
    finding_code: str,
    analysis_code: Optional[str] = None,
) -> List[PaymentOfficerReviewResponse]:
    stmt = select(PaymentOfficerReview).where(PaymentOfficerReview.finding_code == finding_code)
    if analysis_code:
        stmt = stmt.where(PaymentOfficerReview.analysis_code == analysis_code)
    rows = list(db.scalars(stmt.order_by(PaymentOfficerReview.id.desc())).all())
    return [
        PaymentOfficerReviewResponse(
            review_code=r.review_code,
            analysis_code=r.analysis_code,
            finding_code=r.finding_code,
            decision=r.decision,
            verification_status=r.verification_status,
            original_finding=json.loads(r.original_finding_snapshot_json or "{}"),
            modified_risk_level=r.modified_risk_level,
            modified_classification=r.modified_classification,
            officer_remarks=r.officer_remarks,
            reviewer_badge=r.reviewer_badge,
            reviewer_role=r.reviewer_role,
            reviewed_at=r.reviewed_at,
        )
        for r in rows
    ]


def list_payment_evidence(
    db: Session,
    analysis_code: Optional[str] = None,
    identifier_type: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedPaymentEvidenceResponse:
    target: Optional[PaymentIntelligenceAnalysis] = None
    if analysis_code:
        target = db.scalar(
            select(PaymentIntelligenceAnalysis).where(
                PaymentIntelligenceAnalysis.analysis_code == analysis_code
            )
        )
        if not target:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Payment intelligence analysis '{analysis_code}' not found.",
            )
    else:
        target = db.scalar(
            select(PaymentIntelligenceAnalysis)
            .order_by(PaymentIntelligenceAnalysis.id.desc())
            .limit(1)
        )

    if not target:
        return PaginatedPaymentEvidenceResponse(
            analysis_code=None, items=[], total=0, limit=limit, offset=offset
        )

    stmt = select(PaymentEvidenceRecord).where(PaymentEvidenceRecord.analysis_id == target.id)
    if identifier_type:
        stmt = stmt.where(PaymentEvidenceRecord.identifier_type == identifier_type)
    rows = list(db.scalars(stmt.order_by(PaymentEvidenceRecord.id.asc())).all())
    return PaginatedPaymentEvidenceResponse(
        analysis_code=target.analysis_code,
        items=[_serialize_evidence(r, target.analysis_code) for r in rows[offset : offset + limit]],
        total=len(rows),
        limit=limit,
        offset=offset,
    )


def get_payment_intelligence_status(db: Session) -> PaymentIntelligenceStatusResponse:
    agent_def = next(a for a in SIX_AGENT_DEFINITIONS if a["agent_id"] == AGENT_ID)
    latest_log = db.scalar(
        select(AIAgentExecutionLog)
        .where(AIAgentExecutionLog.agent_name == AGENT_NAME)
        .order_by(AIAgentExecutionLog.id.desc())
        .limit(1)
    )
    llm_status = get_llm_provider("payment_intelligence").get_status().model_dump()
    return PaymentIntelligenceStatusResponse(
        agent_id=agent_def["agent_id"],
        agent_name=agent_def["name"],
        role=agent_def["role"],
        status=latest_log.status if latest_log else "Idle",
        execution_mode=agent_def["execution_mode"],
        llm_provider=llm_status,
        workflow_nodes=PAYMENT_INTELLIGENCE_WORKFLOW_NODES,
        latest_execution=latest_log,
    )
