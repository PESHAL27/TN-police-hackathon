import hashlib
import json
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.agents.website_investigation.graph import (
    WEBSITE_INVESTIGATION_WORKFLOW_NODES,
    website_investigation_graph,
)
from app.agents.website_investigation.url_normalizer import defang_text
from app.core.config import get_settings
from app.core.logging import logger
from app.database.base import utc_now
from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ExtractedIndicator,
    InvestigationCase,
    InvestigationEvidence,
    RiskAssessment,
    ThreatIntelligenceRecord,
    Website,
    WebsiteInspection,
    WebsiteInvestigationAnalysis,
    WebsiteInvestigationFinding,
)
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    InvestigatedDomainSummary,
    NormalizedWebsiteObservation,
    PaginatedWebsiteFindingsResponse,
    PaginatedWebsiteInspectionsResponse,
    PaginatedWebsiteResultsResponse,
    WebsiteCorrelationItem,
    WebsiteFindingItem,
    WebsiteInspectionItem,
    WebsiteInvestigationResultResponse,
    WebsiteInvestigationStatusResponse,
)
from app.services.audit_service import record_audit_event
from app.services.llm_provider import get_llm_provider
from app.services.threat_intelligence_service import _resolve_scope_complaints

AGENT_ID = "agent-4"
AGENT_NAME = "Website Investigation"
PROCESSING_MODE = "deterministic_passive"


def _compute_website_fingerprint(
    complaints: List[Complaint],
    stored_indicators: List[ExtractedIndicator],
    stored_websites: List[Website],
    urls_or_domains: Optional[List[str]] = None,
    enable_browser_inspection: bool = False,
    enable_domain_lookups: bool = False,
    enable_blacklist_checks: bool = False,
    target_url: Optional[str] = None,
) -> str:
    payload = json.dumps(
        {
            "processing_mode": PROCESSING_MODE,
            "flags": {
                "browser": bool(enable_browser_inspection),
                "domain": bool(enable_domain_lookups),
                "blacklist": bool(enable_blacklist_checks),
                "target_url": (target_url or "").strip(),
            },
            "urls_or_domains": sorted(u.strip() for u in (urls_or_domains or []) if u and u.strip()),
            "complaints": [
                {
                    "id": c.id,
                    "complaint_code": c.complaint_code,
                    "case_id": c.case_id,
                    "district": c.district,
                    "category": c.category,
                    "summary": c.summary,
                    "suspect_domain": c.suspect_domain or "",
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
                    "confidence_label": i.confidence_label or "",
                    "extraction_method": i.extraction_method or "",
                }
                for i in sorted(stored_indicators, key=lambda r: r.id)
            ],
            "websites": [
                {
                    "id": w.id,
                    "case_id": w.case_id,
                    "domain": w.domain,
                    "url_defanged": w.url_defanged,
                    "reputation": w.reputation,
                }
                for w in sorted(stored_websites, key=lambda r: r.id)
            ],
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _serialize_finding(row: WebsiteInvestigationFinding) -> WebsiteFindingItem:
    return WebsiteFindingItem(
        finding_id=row.finding_id,
        finding_type=row.finding_type,
        domain=row.domain,
        title=row.title,
        description=row.description,
        evidence_type=row.evidence_type,
        related_complaints=json.loads(row.related_complaints_json or "[]"),
        related_cases=json.loads(row.related_cases_json or "[]"),
        related_indicators=json.loads(row.related_indicators_json or "[]"),
        supporting_evidence=json.loads(row.supporting_evidence_json or "[]"),
        preliminary_risk_level=row.preliminary_risk_level,
        risk_score=row.risk_score,
        risk_explanation=row.risk_explanation,
        detection_method=row.detection_method,
        verification_status=row.verification_status,
        recommended_action=row.recommended_action,
        created_at=row.created_at.isoformat() if row.created_at else None,
    )


def _serialize_inspection(db: Session, row: WebsiteInspection) -> WebsiteInspectionItem:
    comp_code = None
    case_code = None
    if row.complaint_id:
        comp = db.get(Complaint, row.complaint_id)
        comp_code = comp.complaint_code if comp else None
    if row.case_id:
        case_obj = db.get(InvestigationCase, row.case_id)
        case_code = case_obj.case_code if case_obj else None

    captured = bool(
        row.screenshot_evidence_code
        and row.screenshot_sha256
        and row.screenshot_status == "captured"
    )
    screenshot_url = (
        f"/api/v1/agents/website-investigation/screenshots/{row.screenshot_evidence_code}"
        if captured
        else None
    )
    return WebsiteInspectionItem(
        inspection_code=row.inspection_code,
        canonical_domain=row.canonical_domain,
        defanged_domain=defang_text(row.canonical_domain),
        original_url_defanged=row.original_url_defanged,
        final_url_defanged=row.final_url_defanged,
        inspection_status=row.inspection_status,
        http_status_code=row.http_status_code,
        page_title=row.page_title,
        redirect_chain=json.loads(row.redirect_chain_json or "[]"),
        extracted_metadata=json.loads(row.extracted_metadata_json or "{}"),
        dom_signals=json.loads(row.dom_signals_json or "{}"),
        domain_intel=json.loads(row.domain_intel_json or "{}"),
        blacklist_results=json.loads(row.blacklist_results_json or "[]"),
        payment_modes=json.loads(row.payment_modes_json or "[]"),
        classification=json.loads(row.classification_json or "{}"),
        risk_breakdown=json.loads(row.risk_breakdown_json or "{}"),
        screenshot_captured=captured,
        screenshot_status=row.screenshot_status,
        screenshot_evidence_code=row.screenshot_evidence_code,
        screenshot_sha256=row.screenshot_sha256,
        screenshot_url=screenshot_url,
        error_detail=row.error_detail,
        complaint_id=row.complaint_id,
        complaint_code=comp_code,
        case_id=row.case_id,
        case_code=case_code,
        inspected_at=row.inspected_at,
    )


def _serialize_analysis(
    db: Session,
    analysis: WebsiteInvestigationAnalysis,
    already_analyzed: bool = False,
    workflow_trace: Optional[List[Dict[str, Any]]] = None,
) -> WebsiteInvestigationResultResponse:
    exec_log = (
        db.get(AIAgentExecutionLog, analysis.execution_log_id)
        if analysis.execution_log_id
        else None
    )
    llm_status = get_llm_provider("website_investigation").get_status().model_dump()
    persisted_trace = json.loads(analysis.workflow_trace_json or "[]")
    effective_trace = workflow_trace if workflow_trace is not None else persisted_trace

    finding_rows = list(
        db.scalars(
            select(WebsiteInvestigationFinding)
            .where(WebsiteInvestigationFinding.analysis_id == analysis.id)
            .order_by(WebsiteInvestigationFinding.id.asc())
        ).all()
    )
    inspection_rows = list(
        db.scalars(
            select(WebsiteInspection)
            .where(WebsiteInspection.analysis_id == analysis.id)
            .order_by(WebsiteInspection.id.asc())
        ).all()
    )
    raw_domains = json.loads(analysis.investigated_domains_json or "[]")
    serialized_domains: List[InvestigatedDomainSummary] = []
    classifications_list: List[Dict[str, Any]] = []
    for dom_item in raw_domains:
        insp_obj = dom_item.get("inspection") or {}
        if insp_obj and not dom_item.get("inspection_summary"):
            dom_sig = insp_obj.get("dom_signals") or {}
            dom_item["inspection_summary"] = {
                "inspection_status": insp_obj.get("inspection_status"),
                "http_status": insp_obj.get("http_status_code"),
                "page_title": insp_obj.get("page_title"),
                "final_url_defanged": insp_obj.get("final_url_defanged"),
                "screenshot_evidence_code": insp_obj.get("screenshot_evidence_code"),
                "screenshot_sha256": insp_obj.get("screenshot_sha256"),
                "screenshot_url": insp_obj.get("screenshot_url"),
                "has_login_form": bool(dom_sig.get("has_login_form")),
                "has_otp_input": bool(dom_sig.get("has_otp_input")),
                "payment_modes_count": len(insp_obj.get("payment_modes") or []),
                "failure_reason": insp_obj.get("error_detail"),
            }
        serialized_domains.append(InvestigatedDomainSummary(**dom_item))
        if dom_item.get("classification"):
            classifications_list.append(
                {"canonical_domain": dom_item.get("canonical_domain"), **dom_item["classification"]}
            )

    handoff = json.loads(analysis.orchestrator_handoff_json or "{}")
    blacklist_summary = handoff.get("blacklist_summary") or {
        "total_matches": sum(len(d.get("blacklist_hits") or []) for d in raw_domains),
    }

    return WebsiteInvestigationResultResponse(
        analysis_code=analysis.analysis_code,
        already_analyzed=already_analyzed,
        processing_mode=analysis.processing_mode,
        llm_provider_status=llm_status,
        total_complaints_analyzed=analysis.total_complaints_analyzed,
        total_websites_normalized=analysis.total_websites_normalized,
        unique_domains_count=analysis.unique_domains_count,
        correlation_count=analysis.correlation_count,
        finding_count=analysis.finding_count,
        normalized_websites=[
            NormalizedWebsiteObservation(**item)
            for item in json.loads(analysis.normalized_websites_json or "[]")
        ],
        investigated_domains=serialized_domains,
        passive_intel_summary=json.loads(analysis.passive_intel_summary_json or "{}"),
        patterns=json.loads(analysis.patterns_json or "[]"),
        correlations=[
            WebsiteCorrelationItem(**c)
            for c in json.loads(analysis.correlations_json or "[]")
        ],
        risk_assessment=json.loads(analysis.risk_assessment_json or "{}"),
        findings=[_serialize_finding(row) for row in finding_rows],
        inspections=[_serialize_inspection(db, row) for row in inspection_rows],
        classifications=classifications_list,
        blacklist_summary=blacklist_summary,
        orchestrator_handoff=handoff,
        workflow_trace=effective_trace,
        execution_log=exec_log,
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
    )


def run_website_investigation_analysis(
    db: Session,
    complaint_ids: Optional[List[str]] = None,
    case_ids: Optional[List[str]] = None,
    urls_or_domains: Optional[List[str]] = None,
    force_reanalyze: bool = False,
    enable_browser_inspection: Optional[bool] = None,
    enable_domain_lookups: Optional[bool] = None,
    enable_blacklist_checks: Optional[bool] = None,
    target_url: Optional[str] = None,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
    dns_resolver: Any = None,
    playwright_factory: Any = None,
    blacklist_adapters: Any = None,
    domain_intel_provider: Any = None,
) -> WebsiteInvestigationResultResponse:
    """Execute the 12-node conditional Website Investigation workflow and persist results."""
    settings = get_settings()
    eff_browser = (
        bool(enable_browser_inspection)
        if enable_browser_inspection is not None
        else bool(settings.website_inspection_enabled)
    )
    eff_domain = (
        bool(enable_domain_lookups)
        if enable_domain_lookups is not None
        else bool(settings.website_domain_lookups_enabled)
    )
    eff_blacklist = (
        bool(enable_blacklist_checks)
        if enable_blacklist_checks is not None
        else bool(settings.website_blacklist_feeds_enabled)
    )
    eff_mode = (
        "controlled_inspection"
        if (eff_browser or eff_domain or eff_blacklist)
        else PROCESSING_MODE
    )

    running_log = db.scalar(
        select(AIAgentExecutionLog).where(
            AIAgentExecutionLog.agent_name == AGENT_NAME,
            AIAgentExecutionLog.status == "Running",
        )
    )
    if running_log:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Website Investigation analysis is already running ({running_log.log_code}).",
        )

    complaints: List[Complaint] = []
    if urls_or_domains and complaint_ids is None and case_ids is None:
        complaints = []
    else:
        complaints = _resolve_scope_complaints(db, complaint_ids=complaint_ids, case_ids=case_ids)

    selected_comp_ids = [c.id for c in complaints]
    linked_case_ids = sorted({c.case_id for c in complaints if c.case_id is not None})

    stored_indicators: List[ExtractedIndicator] = []
    stored_websites: List[Website] = []
    cases_by_id: Dict[int, InvestigationCase] = {}

    if selected_comp_ids:
        if complaint_ids is None and case_ids is None:
            stored_indicators = list(
                db.scalars(
                    select(ExtractedIndicator)
                    .where(ExtractedIndicator.indicator_type.in_(["URL", "Domain"]))
                    .order_by(ExtractedIndicator.id.asc())
                ).all()
            )
            stored_websites = list(
                db.scalars(select(Website).order_by(Website.id.asc())).all()
            )
        else:
            ind_filter = and_(
                ExtractedIndicator.indicator_type.in_(["URL", "Domain"]),
                ExtractedIndicator.complaint_id.in_(selected_comp_ids),
            )
            if linked_case_ids:
                ind_filter = and_(
                    ExtractedIndicator.indicator_type.in_(["URL", "Domain"]),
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
                stored_websites = list(
                    db.scalars(
                        select(Website)
                        .where(Website.case_id.in_(linked_case_ids))
                        .order_by(Website.id.asc())
                    ).all()
                )
    elif urls_or_domains:
        stored_websites = list(db.scalars(select(Website).order_by(Website.id.asc())).all())

    all_case_ids = sorted(
        set(linked_case_ids)
        | {i.case_id for i in stored_indicators if i.case_id is not None}
        | {w.case_id for w in stored_websites if w.case_id is not None}
    )
    if all_case_ids:
        for k in db.scalars(
            select(InvestigationCase).where(InvestigationCase.id.in_(all_case_ids))
        ).all():
            cases_by_id[k.id] = k

    has_any_scope = bool(
        selected_comp_ids or (urls_or_domains and len(urls_or_domains) > 0) or target_url
    )
    fingerprint = _compute_website_fingerprint(
        complaints,
        stored_indicators,
        stored_websites,
        urls_or_domains=urls_or_domains,
        enable_browser_inspection=eff_browser,
        enable_domain_lookups=eff_domain,
        enable_blacklist_checks=eff_blacklist,
        target_url=target_url,
    )

    if has_any_scope and not force_reanalyze:
        existing = db.scalar(
            select(WebsiteInvestigationAnalysis)
            .where(WebsiteInvestigationAnalysis.input_fingerprint == fingerprint)
            .order_by(WebsiteInvestigationAnalysis.id.desc())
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
        execution_mode=eff_mode,
        status="Running",
        current_task=(
            f"Controlled website inspection across {target_url}"
            if target_url
            else f"Website investigation across {len(complaints)} complaint(s)"
        ),
        duration_ms=0,
        message="LangGraph Website Investigation workflow started.",
        started_at=started_at,
        executed_at=started_at,
    )
    db.add(exec_log)
    db.commit()
    db.refresh(exec_log)

    created_holder: Dict[str, WebsiteInvestigationAnalysis] = {}

    def _persist_in_tx(state: Dict[str, Any]) -> Dict[str, Any]:
        normalized_websites = state.get("normalized_websites") or []
        investigated_domains = state.get("investigated_domains") or []
        correlations = state.get("website_correlations") or []
        patterns = state.get("detected_patterns") or []
        passive_summary = state.get("passive_intel_summary") or {}
        overall_risk = state.get("overall_risk_assessment") or {}
        findings = state.get("findings") or []
        handoff = state.get("orchestrator_handoff") or {}

        # 1. Sync non-demo Website records for complaint-linked cases (never overwrite demo rows)
        website_id_by_domain: Dict[str, int] = {}
        case_scores: Dict[int, int] = {}
        for dom_entry in investigated_domains:
            dom = dom_entry["canonical_domain"]
            defanged_dom = dom_entry["defanged_domain"]
            risk = dom_entry["risk_assessment"]
            if dom_entry.get("is_demo_only"):
                continue

            linked_cids: List[int] = []
            for code in dom_entry.get("complaint_codes") or []:
                comp_match = next((c for c in complaints if c.complaint_code == code and c.case_id), None)
                if comp_match and comp_match.case_id:
                    cid_val = comp_match.case_id
                    if cid_val not in linked_cids:
                        linked_cids.append(cid_val)
                    prev = case_scores.get(cid_val, 0)
                    if risk["risk_score"] > prev:
                        case_scores[cid_val] = risk["risk_score"]

            for linked_cid in linked_cids:
                existing_web = db.scalar(
                    select(Website).where(
                        Website.case_id == linked_cid,
                        Website.domain.in_([dom, defanged_dom]),
                    )
                )
                primary_url = (dom_entry.get("defanged_urls") or [defanged_dom])[0]
                p_intel = dom_entry.get("passive_intel") or {}
                dns_val = (p_intel.get("dns") or {}).get("records") or {}
                rdap_val = (p_intel.get("rdap_whois") or {}).get("value") or {}
                asn_val = (p_intel.get("asn_ip") or {}).get("value") or {}
                tls_val = (p_intel.get("tls_ssl") or {}).get("value") or {}
                insp_obj = dom_entry.get("inspection") or {}
                bl_hits = dom_entry.get("blacklist_hits") or []
                reputation_label = (
                    f"Matched Blacklist Provider ({len(bl_hits)} hit(s))"
                    if bl_hits
                    else "Unverified (External Reputation Unavailable)"
                )
                verdict_label = (
                    "Controlled Inspection Completed"
                    if insp_obj.get("inspection_status") == "completed"
                    else "Under Review (Passive Baseline)"
                )
                http_val = (
                    f"HTTP {insp_obj['http_status_code']}"
                    if insp_obj.get("http_status_code") is not None
                    else None
                )
                ns_str = ", ".join(dns_val.get("NS") or [])[:255] or None
                asn_str = asn_val.get("org") or asn_val.get("asn")
                reg_str = rdap_val.get("registrar")
                ssl_str = tls_val.get("issuer")
                if existing_web is None:
                    new_web = Website(
                        case_id=linked_cid,
                        domain=defanged_dom,
                        url_defanged=primary_url[:512],
                        asn=str(asn_str)[:120] if asn_str else None,
                        registrar=str(reg_str)[:160] if reg_str else None,
                        nameservers=ns_str,
                        ssl_issuer=str(ssl_str)[:160] if ssl_str else None,
                        http_status=http_val,
                        reputation=reputation_label,
                        verdict=verdict_label,
                        risk_score=int(risk["risk_score"]),
                    )
                    db.add(new_web)
                    db.flush()
                    website_id_by_domain.setdefault(defanged_dom, new_web.id)
                else:
                    if existing_web.reputation != "Flagged in Demo Schema":
                        existing_web.url_defanged = primary_url[:512]
                        existing_web.reputation = reputation_label
                        existing_web.verdict = verdict_label
                        existing_web.risk_score = int(risk["risk_score"])
                        if reg_str:
                            existing_web.registrar = str(reg_str)[:160]
                        if asn_str:
                            existing_web.asn = str(asn_str)[:120]
                        if ssl_str:
                            existing_web.ssl_issuer = str(ssl_str)[:160]
                        if ns_str:
                            existing_web.nameservers = ns_str
                        if http_val:
                            existing_web.http_status = http_val[:80]
                    website_id_by_domain.setdefault(defanged_dom, existing_web.id)

        # 2. Upsert RiskAssessment for linked cases
        for cid, max_score in case_scores.items():
            lvl = (
                "Critical"
                if max_score >= 80
                else ("High" if max_score >= 60 else ("Medium" if max_score >= 30 else "Low"))
            )
            ra = db.scalar(
                select(RiskAssessment).where(
                    RiskAssessment.case_id == cid,
                    RiskAssessment.assessed_by == AGENT_NAME,
                )
            )
            rationale = (
                f"Preliminary passive website risk {max_score}/100 ({lvl}). "
                "External WHOIS/DNS/CT/reputation feeds unavailable; requires human verification."
            )
            if ra is None:
                db.add(
                    RiskAssessment(
                        case_id=cid,
                        overall_score=max_score,
                        risk_level=lvl,
                        domain_signal_score=max_score,
                        rationale=rationale,
                        assessed_by=AGENT_NAME,
                    )
                )
            else:
                ra.overall_score = max_score
                ra.risk_level = lvl
                ra.domain_signal_score = max_score
                ra.rationale = rationale

        # 3. Persist WebsiteInvestigationAnalysis snapshot
        handoff_to_save = {
            **handoff,
            "blacklist_summary": state.get("blacklist_summary") or {},
        }
        analysis_row = WebsiteInvestigationAnalysis(
            analysis_code=f"WIA-{uuid.uuid4().hex[:8].upper()}",
            input_fingerprint=fingerprint,
            processing_mode=state.get("processing_mode", eff_mode),
            total_complaints_analyzed=len(complaints),
            total_websites_normalized=len(normalized_websites),
            unique_domains_count=len(investigated_domains),
            correlation_count=len(correlations),
            finding_count=len(findings),
            preliminary_risk_level=overall_risk.get("preliminary_risk_level", "Low"),
            overall_risk_score=int(overall_risk.get("risk_score", 0)),
            normalized_websites_json=json.dumps(normalized_websites),
            investigated_domains_json=json.dumps(investigated_domains),
            passive_intel_summary_json=json.dumps(passive_summary),
            patterns_json=json.dumps(patterns),
            correlations_json=json.dumps(correlations),
            risk_assessment_json=json.dumps(overall_risk),
            orchestrator_handoff_json=json.dumps(handoff_to_save),
            workflow_trace_json=json.dumps(state.get("node_trace") or []),
            execution_log_id=exec_log.id,
        )
        db.add(analysis_row)
        db.flush()

        # 3b. Persist WebsiteInspection + Screenshot InvestigationEvidence records (never fake placeholders)
        inspections_list = list(state.get("inspections") or [])
        domains_by_canonical = {
            d["canonical_domain"]: d for d in investigated_domains if d.get("canonical_domain")
        }
        if target_url and not inspections_list:
            # Explicit /inspect call when browser inspection was skipped/disabled
            for dom_k, dom_v in domains_by_canonical.items():
                inspections_list.append(
                    {
                        "canonical_domain": dom_k,
                        "original_url": target_url,
                        "final_url": None,
                        "inspection_status": "skipped_browser_disabled",
                        "failure_reason": "Browser inspection disabled in request configuration.",
                        "inspected_at": utc_now().isoformat(),
                    }
                )
                break

        first_linked_cid = linked_case_ids[0] if linked_case_ids else None
        first_comp_id = complaints[0].id if complaints else None
        for insp in inspections_list:
            can_dom = insp.get("canonical_domain") or ""
            def_dom = defang_text(can_dom) if can_dom else ""
            dom_entry = domains_by_canonical.get(can_dom) or {}
            ev_id: Optional[int] = None
            ev_code = insp.get("screenshot_evidence_code")
            ev_sha = insp.get("screenshot_sha256")
            storage_rel = insp.get("storage_path")
            ev_file = f"{ev_code}.png" if ev_code else None
            shot_status = insp.get("screenshot_status") or (
                "captured" if (ev_code and ev_sha) else "not_attempted"
            )

            target_case_id = first_linked_cid
            if not target_case_id and dom_entry.get("case_codes"):
                c_obj = next(
                    (k for k in cases_by_id.values() if k.case_code == dom_entry["case_codes"][0]),
                    None,
                )
                if c_obj:
                    target_case_id = c_obj.id

            if shot_status == "captured" and ev_code and ev_sha and target_case_id:
                existing_ev = db.scalar(
                    select(InvestigationEvidence).where(
                        InvestigationEvidence.evidence_code == ev_code
                    )
                )
                if existing_ev is None:
                    ev_row = InvestigationEvidence(
                        evidence_code=ev_code,
                        case_id=target_case_id,
                        artifact_name=ev_file or f"{ev_code}.png",
                        artifact_type="website_screenshot_png",
                        sha256_hash=ev_sha,
                        storage_path=storage_rel or f"evidence_screenshots/{ev_code}.png",
                        collected_by=AGENT_NAME,
                    )
                    db.add(ev_row)
                    db.flush()
                    ev_id = ev_row.id
                else:
                    ev_id = existing_ev.id

            insp_dt = None
            if insp.get("inspected_at"):
                try:
                    insp_dt = datetime.fromisoformat(str(insp["inspected_at"]))
                except ValueError:
                    insp_dt = utc_now()

            payment_modes_payload = (
                list(insp.get("payment_modes") or [])
                or list((dom_entry.get("payment_indicators") or {}).get("payment_modes") or [])
            )
            orig_def = insp.get("original_url_defanged") or defang_text(insp.get("original_url") or can_dom)
            db.add(
                WebsiteInspection(
                    inspection_code=insp.get("inspection_code") or f"WINS-{uuid.uuid4().hex[:8].upper()}",
                    analysis_id=analysis_row.id,
                    website_id=website_id_by_domain.get(def_dom),
                    complaint_id=first_comp_id,
                    case_id=target_case_id,
                    evidence_id=ev_id,
                    canonical_domain=can_dom,
                    original_url_defanged=orig_def[:512],
                    final_url_defanged=(
                        str(insp["final_url_defanged"])[:512]
                        if insp.get("final_url_defanged")
                        else None
                    ),
                    inspection_status=insp.get("inspection_status", "unknown"),
                    http_status_code=insp.get("http_status_code"),
                    page_title=(insp.get("page_title") or "")[:512] or None,
                    redirect_chain_json=json.dumps(insp.get("redirect_chain") or []),
                    extracted_metadata_json=json.dumps(insp.get("extracted_metadata") or {}),
                    dom_signals_json=json.dumps(insp.get("dom_signals") or {}),
                    domain_intel_json=json.dumps(dom_entry.get("passive_intel") or {}),
                    blacklist_results_json=json.dumps(dom_entry.get("blacklist_results") or []),
                    payment_modes_json=json.dumps(payment_modes_payload),
                    classification_json=json.dumps(dom_entry.get("classification") or {}),
                    risk_breakdown_json=json.dumps(dom_entry.get("risk_assessment") or {}),
                    screenshot_evidence_code=ev_code if shot_status == "captured" else None,
                    screenshot_sha256=ev_sha if shot_status == "captured" else None,
                    screenshot_status=shot_status,
                    error_detail=insp.get("error_detail") or insp.get("failure_reason"),
                    inspected_at=insp_dt or utc_now(),
                )
            )

        # 4. Persist WebsiteInvestigationFinding children
        for f in findings:
            db.add(
                WebsiteInvestigationFinding(
                    finding_id=f["finding_id"],
                    analysis_id=analysis_row.id,
                    website_id=website_id_by_domain.get(f["domain"]),
                    finding_type=f["finding_type"],
                    domain=f["domain"],
                    title=f["title"],
                    description=f["description"],
                    evidence_type=f["evidence_type"],
                    related_complaints_json=json.dumps(f.get("related_complaints") or []),
                    related_cases_json=json.dumps(f.get("related_cases") or []),
                    related_indicators_json=json.dumps(f.get("related_indicators") or []),
                    supporting_evidence_json=json.dumps(f.get("supporting_evidence") or []),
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
            action="ANALYZE_WEBSITE_INVESTIGATION",
            resource_type="website_investigation_analysis",
            resource_id=analysis_row.analysis_code,
            detail=(
                f"Domains={len(investigated_domains)}, Correlations={len(correlations)}, "
                f"Findings={len(findings)}, Mode={PROCESSING_MODE}"
            ),
            ip_address=ip_address,
        )
        created_holder["row"] = analysis_row
        return {
            "persisted": True,
            "analysis_code": analysis_row.analysis_code,
            "domains_persisted": len(investigated_domains),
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
                "summary": c.summary,
                "suspect_domain": c.suspect_domain,
                "suspect_upi": c.suspect_upi,
            }
            for c in complaints
        ],
        "threat_records_snapshot": [
            {
                "id": t.id,
                "record_code": t.record_code,
                "indicator_value": t.indicator,
                "normalized_value": t.indicator.replace("[.]", ".").lower(),
                "threat_category": t.threat_category,
                "severity": t.severity,
                "source_feed": t.source_feed,
            }
            for t in db.scalars(select(ThreatIntelligenceRecord)).all()
        ],
        "enable_browser_inspection": eff_browser,
        "enable_domain_lookups": eff_domain,
        "enable_blacklist_checks": eff_blacklist,
        "target_url": target_url,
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
                "extraction_method": ind.extraction_method,
                "confidence_label": ind.confidence_label,
                "status": ind.status,
            }
            for ind in stored_indicators
        ],
        "stored_websites_snapshot": [
            {
                "id": w.id,
                "case_id": w.case_id,
                "case_code": cases_by_id[w.case_id].case_code
                if w.case_id and w.case_id in cases_by_id
                else None,
                "canonical_domain": w.domain.replace("[.]", ".").lower(),
                "url_defanged": w.url_defanged,
                "reputation": w.reputation,
                "verdict": w.verdict,
                "is_demo_record": (
                    w.reputation == "Flagged in Demo Schema"
                    or "sample" in (w.http_status or "").lower()
                ),
            }
            for w in stored_websites
        ],
        "raw_website_inputs": [{"value": u} for u in (urls_or_domains or []) if u and u.strip()],
    }

    configurable_cfg: Dict[str, Any] = {
        "persist_fn": _persist_in_tx,
        "trace_collector": trace_collector,
    }
    if dns_resolver is not None:
        configurable_cfg["dns_resolver"] = dns_resolver
    if playwright_factory is not None:
        configurable_cfg["playwright_factory"] = playwright_factory
    if blacklist_adapters is not None:
        configurable_cfg["blacklist_adapters"] = blacklist_adapters
    if domain_intel_provider is not None:
        configurable_cfg["domain_intel_provider"] = domain_intel_provider

    try:
        final_state = website_investigation_graph.invoke(
            initial_state,
            config={"configurable": configurable_cfg},
        )
        duration_ms = int((time.perf_counter() - start_perf) * 1000)
        completed_at = utc_now()
        final_trace = final_state.get("node_trace") or trace_collector

        if not final_state.get("is_valid"):
            errors = final_state.get("validation_errors") or [
                "No website URLs or domains available for passive investigation."
            ]
            exec_log.status = "Failed"
            exec_log.completed_at = completed_at
            exec_log.duration_ms = duration_ms
            exec_log.error_detail = "; ".join(errors)
            exec_log.message = "Website investigation input validation failed."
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
            f"Completed passive inspection across {len(final_state.get('investigated_domains') or [])} "
            f"domain(s): {len(final_state.get('website_correlations') or [])} correlation(s), "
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
        logger.error("Website Investigation workflow failed", exc_info=exc)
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
            log_row.message = "Website Investigation workflow execution failed."
            log_row.workflow_trace_json = json.dumps(failed_trace)
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Website Investigation workflow execution failed: {exc}",
        ) from exc


def get_website_results(
    db: Session, limit: int = 20, offset: int = 0
) -> PaginatedWebsiteResultsResponse:
    all_rows = list(
        db.scalars(
            select(WebsiteInvestigationAnalysis).order_by(WebsiteInvestigationAnalysis.id.desc())
        ).all()
    )
    total = len(all_rows)
    return PaginatedWebsiteResultsResponse(
        items=[_serialize_analysis(db, r, already_analyzed=True) for r in all_rows[offset : offset + limit]],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_website_results_for_complaint(
    db: Session, complaint_identifier: str
) -> WebsiteInvestigationResultResponse:
    repo = CyberPatrolRepository(db)
    complaint = repo.get_complaint(complaint_identifier)
    if not complaint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Complaint '{complaint_identifier}' not found.",
        )

    all_rows = list(
        db.scalars(
            select(WebsiteInvestigationAnalysis).order_by(WebsiteInvestigationAnalysis.id.desc())
        ).all()
    )
    for row in all_rows:
        obs_list = json.loads(row.normalized_websites_json or "[]")
        if any(o.get("complaint_code") == complaint.complaint_code for o in obs_list):
            return _serialize_analysis(db, row, already_analyzed=True)

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"No Website Investigation results found for complaint '{complaint.complaint_code}'. Run analyze first.",
    )


def get_website_findings(
    db: Session,
    analysis_code: Optional[str] = None,
    risk_level: Optional[str] = None,
    finding_type: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedWebsiteFindingsResponse:
    target_analysis: Optional[WebsiteInvestigationAnalysis] = None
    if analysis_code:
        target_analysis = db.scalar(
            select(WebsiteInvestigationAnalysis).where(
                WebsiteInvestigationAnalysis.analysis_code == analysis_code
            )
        )
        if not target_analysis:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Website investigation analysis '{analysis_code}' not found.",
            )
    else:
        target_analysis = db.scalar(
            select(WebsiteInvestigationAnalysis)
            .order_by(WebsiteInvestigationAnalysis.id.desc())
            .limit(1)
        )

    if not target_analysis:
        return PaginatedWebsiteFindingsResponse(
            analysis_code=None, items=[], total=0, limit=limit, offset=offset
        )

    stmt = select(WebsiteInvestigationFinding).where(
        WebsiteInvestigationFinding.analysis_id == target_analysis.id
    )
    if risk_level:
        stmt = stmt.where(WebsiteInvestigationFinding.preliminary_risk_level == risk_level)
    if finding_type:
        stmt = stmt.where(WebsiteInvestigationFinding.finding_type == finding_type)

    rows = list(
        db.scalars(stmt.order_by(WebsiteInvestigationFinding.id.asc())).all()
    )
    total = len(rows)
    return PaginatedWebsiteFindingsResponse(
        analysis_code=target_analysis.analysis_code,
        items=[_serialize_finding(r) for r in rows[offset : offset + limit]],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_website_investigation_status(db: Session) -> WebsiteInvestigationStatusResponse:
    agent_def = next(a for a in SIX_AGENT_DEFINITIONS if a["agent_id"] == AGENT_ID)
    latest_log = db.scalar(
        select(AIAgentExecutionLog)
        .where(AIAgentExecutionLog.agent_name == AGENT_NAME)
        .order_by(AIAgentExecutionLog.id.desc())
        .limit(1)
    )
    llm_status = get_llm_provider("website_investigation").get_status().model_dump()
    return WebsiteInvestigationStatusResponse(
        agent_id=agent_def["agent_id"],
        agent_name=agent_def["name"],
        role=agent_def["role"],
        status=latest_log.status if latest_log else "Idle",
        execution_mode=agent_def["execution_mode"],
        llm_provider=llm_status,
        workflow_nodes=WEBSITE_INVESTIGATION_WORKFLOW_NODES,
        latest_execution=latest_log,
    )


def run_controlled_website_inspection(
    db: Session,
    target_url: str,
    complaint_id: Optional[str] = None,
    case_id: Optional[str] = None,
    enable_browser_inspection: bool = True,
    enable_domain_lookups: bool = True,
    enable_blacklist_checks: bool = True,
    force_reanalyze: bool = True,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
    dns_resolver: Any = None,
    playwright_factory: Any = None,
    blacklist_adapters: Any = None,
    domain_intel_provider: Any = None,
) -> WebsiteInvestigationResultResponse:
    """Execute explicit authorized controlled inspection against a target URL."""
    cleaned_url = (target_url or "").strip()
    if not cleaned_url:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="target_url is required for controlled website inspection.",
        )
    return run_website_investigation_analysis(
        db=db,
        complaint_ids=[complaint_id] if complaint_id else None,
        case_ids=[case_id] if case_id else None,
        urls_or_domains=[cleaned_url],
        force_reanalyze=force_reanalyze,
        enable_browser_inspection=enable_browser_inspection,
        enable_domain_lookups=enable_domain_lookups,
        enable_blacklist_checks=enable_blacklist_checks,
        target_url=cleaned_url,
        actor_context=actor_context,
        ip_address=ip_address,
        dns_resolver=dns_resolver,
        playwright_factory=playwright_factory,
        blacklist_adapters=blacklist_adapters,
        domain_intel_provider=domain_intel_provider,
    )


def list_website_inspections(
    db: Session,
    canonical_domain: Optional[str] = None,
    inspection_status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedWebsiteInspectionsResponse:
    stmt = select(WebsiteInspection)
    if canonical_domain:
        stmt = stmt.where(WebsiteInspection.canonical_domain.ilike(f"%{canonical_domain.strip()}%"))
    if inspection_status:
        stmt = stmt.where(WebsiteInspection.inspection_status == inspection_status.strip())
    rows = list(db.scalars(stmt.order_by(WebsiteInspection.id.desc())).all())
    total = len(rows)
    return PaginatedWebsiteInspectionsResponse(
        items=[_serialize_inspection(db, r) for r in rows[offset : offset + limit]],
        total=total,
        limit=limit,
        offset=offset,
    )


_EVIDENCE_CODE_RE = re.compile(r"^(?:EVD|EVID)-[A-Za-z0-9_-]{4,32}$")


def get_screenshot_file_path(db: Session, evidence_code: str) -> Path:
    code = (evidence_code or "").strip()
    if not _EVIDENCE_CODE_RE.match(code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid screenshot evidence code format.",
        )

    insp = db.scalar(
        select(WebsiteInspection).where(WebsiteInspection.screenshot_evidence_code == code)
    )
    ev = db.scalar(
        select(InvestigationEvidence).where(InvestigationEvidence.evidence_code == code)
    )
    if not insp and not ev:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Screenshot evidence '{code}' not found.",
        )

    base_dir = Path(get_settings().screenshot_evidence_path).resolve()
    target_path = (base_dir / f"{code}.png").resolve()
    try:
        if not target_path.is_relative_to(base_dir):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid screenshot path.")
    except AttributeError:
        if str(target_path).find(str(base_dir)) != 0:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid screenshot path.")

    if not target_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Screenshot artifact '{code}.png' is missing from storage.",
        )
    return target_path
