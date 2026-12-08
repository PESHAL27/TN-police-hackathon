from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    database_connected: bool
    timestamp: datetime


class SystemStatusResponse(BaseModel):
    app_name: str
    version: str
    environment: str
    database_backend: str
    database_connected: bool
    agents_execution_mode: str
    counts: Dict[str, int]


class ComplaintCreate(BaseModel):
    ncrp_ack_no: str = Field(..., min_length=4, max_length=64)
    district: str = Field(..., min_length=2, max_length=80)
    category: str = Field(..., min_length=2, max_length=80)
    channel: str = Field(default="NCRP Portal", max_length=64)
    loss_amount_inr: float = Field(default=0.0, ge=0.0)
    summary: str = Field(default="", max_length=4000)
    victim_reference: str = Field(default="Masked Reference", max_length=80)
    contact_info: Optional[str] = Field(default=None, max_length=64)
    suspect_domain: Optional[str] = Field(default=None, max_length=255)
    suspect_upi: Optional[str] = Field(default=None, max_length=120)
    priority: str = Field(default="Medium", max_length=24)


class ComplaintResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    complaint_code: str
    ncrp_ack_no: str
    district: str
    category: str
    channel: str
    loss_amount_inr: float
    summary: str
    victim_reference: str
    masked_contact: Optional[str]
    suspect_domain: Optional[str]
    suspect_upi: Optional[str]
    priority: str
    triage_status: str
    case_id: Optional[int]
    created_at: datetime


class InvalidRowReport(BaseModel):
    row_number: int
    reason: str
    raw_ack_no: Optional[str] = None


class ComplaintUploadResponse(BaseModel):
    batch_code: str
    original_filename: str
    stored_filename: str
    total_rows: int
    imported_rows: int
    duplicate_rows: int
    invalid_rows: int
    column_mapping_used: Dict[str, str]
    invalid_row_details: List[InvalidRowReport]


class InvestigationCaseCreate(BaseModel):
    ncrp_ref: str = Field(..., min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=200)
    category: str = Field(..., min_length=2, max_length=80)
    district: str = Field(..., min_length=2, max_length=80)
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_level: str = Field(default="Low", max_length=24)
    case_status: str = Field(default="Active Investigation", max_length=48)
    summary: str = Field(default="", max_length=4000)


class InvestigationCaseResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_code: str
    ncrp_ref: str
    title: str
    category: str
    district: str
    risk_score: int
    risk_level: str
    case_status: str
    summary: str
    created_at: datetime
    updated_at: datetime


class IndicatorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    indicator_code: str
    case_id: int
    indicator_type: str
    indicator_value: str
    relationship_note: str
    confidence_label: str
    status: str
    created_at: datetime


class ThreatRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    record_code: str
    case_id: Optional[int]
    threat_category: str
    severity: str
    indicator: str
    blacklist_hits: str
    source_feed: str
    summary: str
    observed_at: datetime


class IntelligenceFindingResponse(BaseModel):
    finding_id: str
    title: str
    description: str
    related_case_ids: List[str]
    risk_level: str
    source: str


class AgentDefinitionResponse(BaseModel):
    agent_id: str
    number: int
    name: str
    role: str
    responsibilities: List[str]
    execution_mode: str


class AgentStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    status: str
    current_task: str
    last_execution: Optional[datetime]
    execution_mode: str


class AgentLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    log_code: str
    agent_id: str = "agent-unknown"
    agent_name: str
    complaint_id: Optional[int] = None
    case_id: Optional[int]
    execution_mode: str = "standby"
    status: str
    current_task: str
    duration_ms: int
    message: str
    error_detail: Optional[str]
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    executed_at: datetime
    workflow_trace: List[Dict[str, Any]] = []


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_code: str
    case_id: Optional[int]
    title: str
    report_category: str
    district: str
    generated_by: str
    status: str
    summary_content: str
    created_at: datetime


class InvestigationCaseDetailResponse(InvestigationCaseResponse):
    complaints: List[ComplaintResponse] = []
    indicators: List[IndicatorResponse] = []
    extra: Dict[str, Any] = {}


class ComplaintAnalyzeRequest(BaseModel):
    force_reanalyze: bool = False


class ExtractedIndicatorIntel(BaseModel):
    indicator_code: str
    indicator_type: str
    masked_value: str
    confidence_label: str
    extraction_method: str
    source_context: str
    status: str


class ClassificationIntel(BaseModel):
    predicted_category: str
    confidence_score: Optional[float] = None
    rule_match_strength: Optional[float] = None
    rule_strength_label: str = "Unmatched"
    is_calibrated_confidence: bool = False
    classification_method: str
    explanation: str
    relevant_evidence: List[str]


class RiskFactorItem(BaseModel):
    factor: str
    points: int
    detail: str


class PreliminaryRiskIntel(BaseModel):
    risk_level: str
    risk_score: int
    scoring_method: str
    contributing_factors: List[RiskFactorItem]
    explanation: str
    missing_information: List[str]
    assessment_disclaimer: str


class ComplaintIntelligenceResultResponse(BaseModel):
    analysis_code: str
    complaint_id: int
    complaint_code: str
    case_id: Optional[int]
    case_code: Optional[str]
    already_analyzed: bool = False
    processing_mode: str
    llm_provider_status: Dict[str, Any]
    classification: ClassificationIntel
    extracted_indicators: List[ExtractedIndicatorIntel]
    fraud_patterns: List[Dict[str, Any]]
    risk_assessment: PreliminaryRiskIntel
    intelligence_summary: str
    orchestrator_handoff: Dict[str, Any]
    execution_log: Optional[AgentLogResponse] = None
    workflow_trace: List[Dict[str, Any]] = []


class ComplaintIntelligenceStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    role: str
    status: str
    execution_mode: str
    llm_provider: Dict[str, Any]
    workflow_nodes: List[str]
    latest_execution: Optional[AgentLogResponse] = None


# ── Threat Intelligence Agent Schemas ──────────────────────────
class ThreatAnalyzeRequest(BaseModel):
    complaint_ids: Optional[List[str]] = None
    case_ids: Optional[List[str]] = None
    force_reanalyze: bool = False


class ThreatCorrelationItem(BaseModel):
    correlation_id: str
    indicator_type: str
    masked_indicator: str
    normalized_hash: str
    complaint_count: int
    complaint_ids: List[int]
    complaint_codes: List[str]
    case_codes: List[str]
    districts: List[str]
    cross_district: bool
    categories: List[str]
    match_method: str
    match_strength: float
    verification_status: str
    provenance: List[Dict[str, Any]] = []
    evidence_summary: str


class RelationshipNodeItem(BaseModel):
    node_id: str
    node_type: str
    label: str
    metadata: Dict[str, Any]


class RelationshipEdgeItem(BaseModel):
    edge_id: str
    source: str
    target: str
    relationship_type: str
    supporting_complaints: List[str]
    evidence_description: str
    match_strength: float
    verification_status: str


class FraudPatternObservation(BaseModel):
    pattern_id: str
    pattern_name: str
    detection_basis: str
    related_complaints: List[str]
    districts: List[str]
    supporting_evidence: str
    explanation: str


class ThreatRiskAssessmentSummary(BaseModel):
    preliminary_threat_risk_level: str
    risk_score: int
    scoring_method: str
    contributing_factors: List[Dict[str, Any]]
    supporting_evidence: List[str]
    explanation: str
    external_reputation_status: str
    verification_status: str


class ThreatFindingItem(BaseModel):
    finding_id: str
    finding_type: str
    title: str
    description: str
    related_complaints: List[str]
    related_cases: List[str]
    related_indicators: List[Dict[str, Any]]
    supporting_evidence: List[str]
    preliminary_risk_level: str
    risk_score: int
    detection_method: str
    verification_status: str
    recommended_action: str
    created_at: Optional[str] = None


class NormalizedIndicatorItem(BaseModel):
    indicator_type: str
    masked_value: str
    normalized_hash: str = ""
    is_masked: bool = False
    correlation_eligible: bool = False
    matching_status: str
    sufficiency_note: str
    record_origin: str
    is_demo_record: bool = False
    external_blacklist_verified: bool = False
    complaint_id: Optional[int] = None
    complaint_code: Optional[str] = None
    case_id: Optional[int] = None
    case_code: Optional[str] = None
    indicator_id: Optional[int] = None
    indicator_code: Optional[str] = None
    extraction_method: str
    provenance_sources: List[Dict[str, Any]] = []


class ThreatAnalysisResultResponse(BaseModel):
    analysis_code: str
    already_analyzed: bool = False
    processing_mode: str
    llm_provider_status: Dict[str, Any]
    total_complaints_analyzed: int
    total_indicators_normalized: int
    matchable_indicators_count: int = 0
    masked_indicators_count: int = 0
    demo_indicators_count: int = 0
    normalized_indicators: List[NormalizedIndicatorItem] = []
    correlation_count: int
    finding_count: int
    correlations: List[ThreatCorrelationItem]
    network_nodes: List[RelationshipNodeItem]
    network_edges: List[RelationshipEdgeItem]
    fraud_patterns: List[FraudPatternObservation]
    threat_risk_assessment: ThreatRiskAssessmentSummary
    findings: List[ThreatFindingItem]
    orchestrator_handoff: Dict[str, Any]
    workflow_trace: List[Dict[str, Any]]
    execution_log: Optional[AgentLogResponse] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class PaginatedThreatResultsResponse(BaseModel):
    items: List[ThreatAnalysisResultResponse]
    total: int
    limit: int
    offset: int


class PaginatedCorrelationsResponse(BaseModel):
    analysis_code: Optional[str] = None
    items: List[ThreatCorrelationItem]
    total: int
    limit: int
    offset: int


class ThreatNetworkResponse(BaseModel):
    analysis_code: Optional[str] = None
    nodes: List[RelationshipNodeItem]
    edges: List[RelationshipEdgeItem]
    total_nodes: int
    total_edges: int
    limit: int
    offset: int


class ThreatIntelligenceStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    role: str
    status: str
    execution_mode: str
    llm_provider: Dict[str, Any]
    workflow_nodes: List[str]
    latest_execution: Optional[AgentLogResponse] = None


# ── Website Investigation Agent Schemas ────────────────────────
class WebsiteAnalyzeRequest(BaseModel):
    complaint_ids: Optional[List[str]] = None
    case_ids: Optional[List[str]] = None
    urls_or_domains: Optional[List[str]] = None
    force_reanalyze: bool = False
    enable_browser_inspection: Optional[bool] = None
    enable_domain_lookups: Optional[bool] = None
    enable_blacklist_checks: Optional[bool] = None


class WebsiteInspectRequest(BaseModel):
    target_url: str
    complaint_id: Optional[str] = None
    case_id: Optional[str] = None
    enable_browser_inspection: bool = True
    enable_domain_lookups: bool = True
    enable_blacklist_checks: bool = True
    force_reanalyze: bool = True


class NormalizedWebsiteObservation(BaseModel):
    original_value: str
    defanged_value: str
    indicator_type: str
    scheme: Optional[str] = None
    hostname: Optional[str] = None
    registered_domain: Optional[str] = None
    subdomain: Optional[str] = None
    port: Optional[int] = None
    path: str = ""
    query_keys: List[str] = []
    canonical_domain: Optional[str] = None
    canonical_url: Optional[str] = None
    domain_hash: str = ""
    is_ip_literal: bool = False
    is_idn: bool = False
    is_masked: bool = False
    is_incomplete: bool = False
    correlation_eligible: bool = False
    matching_status: str
    sufficiency_note: str
    record_origin: str
    is_demo_record: bool = False
    complaint_id: Optional[int] = None
    complaint_code: Optional[str] = None
    case_id: Optional[int] = None
    case_code: Optional[str] = None
    indicator_id: Optional[int] = None
    indicator_code: Optional[str] = None
    extraction_method: Optional[str] = None
    provenance_sources: List[Dict[str, Any]] = []


class WebsitePatternItem(BaseModel):
    pattern_code: str
    pattern_name: str
    evidence_type: str
    severity_weight: int
    matched_tokens: List[Any] = []
    detail: str
    review_note: str


class InvestigatedDomainSummary(BaseModel):
    canonical_domain: str
    defanged_domain: str
    registered_domain: str
    subdomains: List[str] = []
    domain_hash: str
    is_ip_literal: bool = False
    is_demo_only: bool = False
    has_demo_reference: bool = False
    observed_paths: List[str] = []
    defanged_urls: List[str] = []
    complaint_codes: List[str] = []
    case_codes: List[str] = []
    indicator_codes: List[str] = []
    passive_intel: Dict[str, Any] = {}
    patterns: List[WebsitePatternItem] = []
    classification: Dict[str, Any] = {}
    blacklist_results: List[Dict[str, Any]] = []
    inspection_summary: Dict[str, Any] = {}
    risk_assessment: Dict[str, Any] = {}


class WebsiteCorrelationItem(BaseModel):
    correlation_id: str
    canonical_domain: str
    defanged_domain: str
    registered_domain: str
    normalized_hash: str
    complaint_count: int
    complaint_ids: List[int]
    complaint_codes: List[str]
    case_codes: List[str]
    districts: List[str]
    cross_district: bool
    observed_paths: List[str] = []
    defanged_urls: List[str] = []
    match_method: str
    match_strength: float
    verification_status: str
    provenance: List[Dict[str, Any]] = []
    evidence_summary: str


class WebsiteFindingItem(BaseModel):
    finding_id: str
    finding_type: str
    domain: str
    title: str
    description: str
    evidence_type: str
    related_complaints: List[str] = []
    related_cases: List[str] = []
    related_indicators: List[str] = []
    supporting_evidence: List[str] = []
    preliminary_risk_level: str
    risk_score: int
    risk_explanation: str = ""
    detection_method: str
    verification_status: str
    recommended_action: str = ""
    created_at: Optional[str] = None


class WebsiteInspectionItem(BaseModel):
    inspection_code: str
    canonical_domain: str
    defanged_domain: str
    original_url_defanged: str
    final_url_defanged: Optional[str] = None
    inspection_status: str
    http_status_code: Optional[int] = None
    page_title: Optional[str] = None
    redirect_chain: List[Dict[str, Any]] = []
    extracted_metadata: Dict[str, Any] = {}
    dom_signals: Dict[str, Any] = {}
    domain_intel: Dict[str, Any] = {}
    blacklist_results: List[Dict[str, Any]] = []
    payment_modes: List[Dict[str, Any]] = []
    classification: Dict[str, Any] = {}
    risk_breakdown: Dict[str, Any] = {}
    screenshot_captured: bool = False
    screenshot_status: str = "not_attempted"
    screenshot_evidence_code: Optional[str] = None
    screenshot_sha256: Optional[str] = None
    screenshot_url: Optional[str] = None
    error_detail: Optional[str] = None
    complaint_id: Optional[int] = None
    complaint_code: Optional[str] = None
    case_id: Optional[int] = None
    case_code: Optional[str] = None
    inspected_at: Optional[datetime] = None


class PaginatedWebsiteInspectionsResponse(BaseModel):
    items: List[WebsiteInspectionItem]
    total: int
    limit: int
    offset: int


class WebsiteInvestigationResultResponse(BaseModel):
    analysis_code: str
    already_analyzed: bool = False
    processing_mode: str
    llm_provider_status: Dict[str, Any]
    total_complaints_analyzed: int
    total_websites_normalized: int
    unique_domains_count: int
    correlation_count: int
    finding_count: int
    normalized_websites: List[NormalizedWebsiteObservation] = []
    investigated_domains: List[InvestigatedDomainSummary] = []
    passive_intel_summary: Dict[str, Any] = {}
    patterns: List[Dict[str, Any]] = []
    correlations: List[WebsiteCorrelationItem] = []
    risk_assessment: Dict[str, Any] = {}
    findings: List[WebsiteFindingItem] = []
    inspections: List[WebsiteInspectionItem] = []
    classifications: List[Dict[str, Any]] = []
    blacklist_summary: Dict[str, Any] = {}
    orchestrator_handoff: Dict[str, Any] = {}
    workflow_trace: List[Dict[str, Any]] = []
    execution_log: Optional[AgentLogResponse] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class PaginatedWebsiteResultsResponse(BaseModel):
    items: List[WebsiteInvestigationResultResponse]
    total: int
    limit: int
    offset: int


class PaginatedWebsiteFindingsResponse(BaseModel):
    analysis_code: Optional[str] = None
    items: List[WebsiteFindingItem]
    total: int
    limit: int
    offset: int


class WebsiteInvestigationStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    role: str
    status: str
    execution_mode: str
    llm_provider: Dict[str, Any]
    workflow_nodes: List[str]
    latest_execution: Optional[AgentLogResponse] = None


# ── Payment Intelligence & Risk Agent Schemas ──────────────────
class PaymentInputItem(BaseModel):
    identifier_type: str
    value: str


class PaymentAnalyzeRequest(BaseModel):
    complaint_ids: Optional[List[str]] = None
    case_ids: Optional[List[str]] = None
    website_inspection_codes: Optional[List[str]] = None
    payment_identifiers: Optional[List[PaymentInputItem]] = None
    force_reanalyze: bool = False


class NormalizedPaymentObservation(BaseModel):
    identifier_type: str
    masked_value: str
    normalized_hash: str = ""
    psp_handle: Optional[str] = None
    bank_prefix: Optional[str] = None
    is_masked: bool = False
    is_branch_only: bool = False
    correlation_eligible: bool = False
    matching_status: str
    sufficiency_note: str
    record_origin: str
    evidence_tier: str = "Observed"
    payment_mode: Optional[str] = None
    is_demo_record: bool = False
    complaint_id: Optional[int] = None
    complaint_code: Optional[str] = None
    case_id: Optional[int] = None
    case_code: Optional[str] = None
    indicator_id: Optional[int] = None
    indicator_code: Optional[str] = None
    payment_identifier_id: Optional[int] = None
    website_inspection_id: Optional[int] = None
    website_inspection_code: Optional[str] = None
    source_url_defanged: Optional[str] = None
    screenshot_evidence_code: Optional[str] = None
    extraction_method: Optional[str] = None
    passive_context: Dict[str, Any] = {}
    provenance_sources: List[Dict[str, Any]] = []


class PaymentCorrelationItem(BaseModel):
    correlation_id: str
    identifier_type: str
    masked_identifier: str
    normalized_hash: str
    psp_handles: List[str] = []
    complaint_count: int
    complaint_ids: List[int]
    complaint_codes: List[str]
    case_codes: List[str]
    website_inspection_codes: List[str] = []
    website_domains: List[str] = []
    districts: List[str]
    cross_district: bool
    categories: List[str] = []
    cumulative_reported_loss_inr: float = 0.0
    loss_aggregation_disclaimer: str = ""
    match_method: str
    match_strength: float
    verification_status: str
    provenance: List[Dict[str, Any]] = []
    evidence_summary: str


class PaymentFraudPatternItem(BaseModel):
    pattern_id: str
    pattern_name: str
    detection_basis: str
    identifier_type: str
    masked_identifier: str
    related_complaints: List[str] = []
    districts: List[str] = []
    cumulative_reported_loss_inr: float = 0.0
    supporting_evidence: str
    explanation: str


class PaymentEvidenceItem(BaseModel):
    evidence_code: str
    analysis_code: Optional[str] = None
    source_type: str
    evidence_tier: str
    payment_mode: str
    identifier_type: str
    masked_identifier: str
    normalized_hash: str = ""
    gateway_domain: Optional[str] = None
    source_url_defanged: Optional[str] = None
    screenshot_evidence_code: Optional[str] = None
    complaint_id: Optional[int] = None
    case_id: Optional[int] = None
    website_inspection_id: Optional[int] = None
    extracted_at: Optional[datetime] = None
    metadata: Dict[str, Any] = {}


class PaginatedPaymentEvidenceResponse(BaseModel):
    analysis_code: Optional[str] = None
    items: List[PaymentEvidenceItem]
    total: int
    limit: int
    offset: int


class PaymentOfficerReviewRequest(BaseModel):
    decision: str = Field(..., pattern="^(accept|reject|modify|requires_further_examination|benign_false_positive)$")
    remarks: str = Field(default="", max_length=1500)
    modified_risk_level: Optional[str] = Field(default=None, max_length=24)
    modified_classification: Optional[str] = Field(default=None, max_length=120)


class PaymentOfficerReviewResponse(BaseModel):
    review_code: str
    analysis_code: str
    finding_code: str
    decision: str
    verification_status: str
    original_finding: Dict[str, Any]
    modified_risk_level: Optional[str] = None
    modified_classification: Optional[str] = None
    officer_remarks: str = ""
    reviewer_badge: str
    reviewer_role: str
    reviewed_at: datetime


class PaymentFindingItem(BaseModel):
    finding_id: str
    finding_type: str
    evidence_type: str
    identifier_type: str
    masked_identifier: str
    title: str
    description: str
    related_complaints: List[str] = []
    related_cases: List[str] = []
    related_indicators: List[Dict[str, Any]] = []
    supporting_evidence: List[str] = []
    total_reported_loss_inr: float = 0.0
    preliminary_risk_level: str
    risk_score: int
    risk_explanation: str = ""
    detection_method: str
    verification_status: str
    human_verification_status: str = "Pending Officer Verification"
    latest_review: Optional[Dict[str, Any]] = None
    review_history: List[Dict[str, Any]] = []
    recommended_action: str = ""
    created_at: Optional[str] = None


class PaymentIntelligenceResultResponse(BaseModel):
    analysis_code: str
    already_analyzed: bool = False
    processing_mode: str
    llm_provider_status: Dict[str, Any]
    total_complaints_analyzed: int
    total_identifiers_normalized: int
    matchable_identifiers_count: int = 0
    masked_identifiers_count: int = 0
    branch_only_ifsc_count: int = 0
    demo_identifiers_count: int = 0
    correlation_count: int
    finding_count: int
    total_linked_loss_inr: float = 0.0
    normalized_payments: List[NormalizedPaymentObservation] = []
    website_payment_profiles: List[Dict[str, Any]] = []
    evidence_records: List[PaymentEvidenceItem] = []
    passive_intel_summary: Dict[str, Any] = {}
    correlations: List[PaymentCorrelationItem] = []
    fraud_patterns: List[PaymentFraudPatternItem] = []
    risk_assessment: Dict[str, Any] = {}
    findings: List[PaymentFindingItem] = []
    orchestrator_handoff: Dict[str, Any] = {}
    workflow_trace: List[Dict[str, Any]] = []
    execution_log: Optional[AgentLogResponse] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class PaginatedPaymentResultsResponse(BaseModel):
    items: List[PaymentIntelligenceResultResponse]
    total: int
    limit: int
    offset: int


class PaginatedPaymentCorrelationsResponse(BaseModel):
    analysis_code: Optional[str] = None
    items: List[PaymentCorrelationItem]
    total: int
    limit: int
    offset: int


class PaginatedPaymentFindingsResponse(BaseModel):
    analysis_code: Optional[str] = None
    items: List[PaymentFindingItem]
    total: int
    limit: int
    offset: int


class PaymentIntelligenceStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    role: str
    status: str
    execution_mode: str
    llm_provider: Dict[str, Any]
    workflow_nodes: List[str]
    latest_execution: Optional[AgentLogResponse] = None


# ── Classification & Reporting Agent Schemas ───────────────────
class ClassificationReportRequest(BaseModel):
    case_ids: Optional[List[str]] = None
    complaint_ids: Optional[List[str]] = None
    report_category: str = Field(default="Investigation Dossier", max_length=80)
    include_markdown: bool = True
    force_reanalyze: bool = False


class ConsolidatedFindingItemResponse(BaseModel):
    item_code: str
    source_agent: str
    source_finding_ids: List[str] = []
    evidence_tier: str
    confidence_label: str
    verification_status: str
    factual_verification_status: str
    title: str
    description: str
    related_complaints: List[str] = []
    related_cases: List[str] = []
    masked_indicators: List[str] = []
    provenance_chain: List[Dict[str, Any]] = []
    specialist_differences: Optional[Dict[str, Any]] = None


class ClassificationReportResultResponse(BaseModel):
    analysis_code: str
    report_code: str
    already_generated: bool = False
    processing_mode: str
    llm_provider_status: Dict[str, Any]
    report_category: str
    overall_classification: str
    preliminary_risk_level: str
    overall_risk_score: int
    consolidated_findings_count: int
    tier_counts: Dict[str, int]
    contradictions_count: int
    unresolved_gaps_count: int
    consolidated_findings: List[ConsolidatedFindingItemResponse] = []
    evidence_availability_matrix: Dict[str, Any] = {}
    gaps_and_contradictions: Dict[str, Any] = {}
    timeline: List[Dict[str, Any]] = []
    risk_synthesis: Dict[str, Any] = {}
    structured_report: Dict[str, Any] = {}
    markdown_content: str = ""
    orchestrator_handoff: Dict[str, Any] = {}
    workflow_trace: List[Dict[str, Any]] = []
    execution_log: Optional[AgentLogResponse] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class PaginatedClassificationResultsResponse(BaseModel):
    items: List[ClassificationReportResultResponse]
    total: int
    limit: int
    offset: int


class ClassificationReportingStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    role: str
    status: str
    execution_mode: str
    llm_provider: Dict[str, Any]
    workflow_nodes: List[str]
    latest_execution: Optional[AgentLogResponse] = None


# ── Chief Intelligence Orchestrator (agent-1) Schemas ──────────
class OrchestratorRunRequest(BaseModel):
    complaint_ids: Optional[List[str]] = None
    case_ids: Optional[List[str]] = None
    execution_strategy: str = Field(default="sequential", pattern="^(sequential|parallel_specialists)$")
    requested_agents: Optional[List[str]] = None
    include_report: bool = True
    report_category: str = Field(default="Investigation Dossier", max_length=80)
    max_retries: int = Field(default=1, ge=0, le=3)
    idempotency_key: Optional[str] = Field(default=None, max_length=120)
    force_reanalyze: bool = False


class OrchestrationStepItem(BaseModel):
    step_order: int
    stage_name: str
    agent_id: str
    agent_name: str
    status: str  # completed | failed | skipped | unavailable
    selection_reason: str
    input_scope: Dict[str, Any] = {}
    output_reference: Optional[str] = None
    specialist_log_code: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 1
    error_detail: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class OrchestratorPlanResponse(BaseModel):
    scope_type: str
    complaints_in_scope: List[str] = []
    cases_in_scope: List[str] = []
    requested_strategy: str
    effective_strategy: str
    strategy_fallback_reason: Optional[str] = None
    planned_steps: List[Dict[str, Any]] = []
    skipped_agents: List[Dict[str, Any]] = []
    unavailable_agents: List[Dict[str, Any]] = []
    dependency_stages: Dict[str, List[str]] = {}
    planning_notes: List[str] = []


class OrchestrationRunResponse(BaseModel):
    run_code: str
    already_executed: bool = False
    idempotency_key: Optional[str] = None
    lifecycle_status: str  # received | planning | executing | partially_completed | completed | failed
    processing_mode: str
    requested_strategy: str
    effective_strategy: str
    strategy_fallback_reason: Optional[str] = None
    llm_provider_status: Dict[str, Any]
    scope_type: str
    complaint_codes: List[str] = []
    case_codes: List[str] = []
    execution_plan: Dict[str, Any] = {}
    steps: List[OrchestrationStepItem] = []
    specialist_outcomes: Dict[str, Any] = {}
    final_report_code: Optional[str] = None
    final_classification: Optional[str] = None
    preliminary_risk_level: Optional[str] = None
    overall_risk_score: Optional[int] = None
    executive_summary: Dict[str, Any] = {}
    officer_handoff: Dict[str, Any] = {}
    workflow_trace: List[Dict[str, Any]] = []
    execution_log: Optional[AgentLogResponse] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class PaginatedOrchestrationRunsResponse(BaseModel):
    items: List[OrchestrationRunResponse]
    total: int
    limit: int
    offset: int


class OrchestratorStatusResponse(BaseModel):
    agent_id: str
    agent_name: str
    role: str
    status: str
    execution_mode: str
    llm_provider: Dict[str, Any]
    workflow_nodes: List[str]
    registered_specialists: List[Dict[str, Any]] = []
    latest_execution: Optional[AgentLogResponse] = None






