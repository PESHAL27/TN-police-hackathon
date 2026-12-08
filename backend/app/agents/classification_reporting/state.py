from typing import Any, Dict, List, TypedDict


class ClassificationReportingState(TypedDict, total=False):
    """Typed LangGraph state flowing through all 8 nodes of the Classification & Reporting Agent."""

    # Node 1: Raw cross-agent collection
    complaints_snapshot: List[Dict[str, Any]]
    cases_snapshot: List[Dict[str, Any]]
    evidence_records_snapshot: List[Dict[str, Any]]
    complaint_analyses_snapshot: List[Dict[str, Any]]
    threat_analyses_snapshot: List[Dict[str, Any]]
    threat_findings_snapshot: List[Dict[str, Any]]
    website_analyses_snapshot: List[Dict[str, Any]]
    website_findings_snapshot: List[Dict[str, Any]]
    payment_analyses_snapshot: List[Dict[str, Any]]
    payment_findings_snapshot: List[Dict[str, Any]]
    agent_logs_snapshot: List[Dict[str, Any]]
    report_category: str
    include_markdown: bool
    processing_mode: str  # "deterministic_passive"
    llm_status: Dict[str, Any]
    is_valid: bool
    validation_errors: List[str]

    # Node 2: Consolidated findings with provenance
    raw_specialist_findings: List[Dict[str, Any]]
    consolidated_findings: List[Dict[str, Any]]
    duplicate_citations_merged: int

    # Node 3: Evidence tier classification & 5-state availability matrix
    classified_findings: List[Dict[str, Any]]
    tier_counts: Dict[str, int]
    evidence_availability_matrix: Dict[str, List[Dict[str, Any]]]

    # Node 4: Contradictions, category normalization, missing info & unresolved questions
    contradictions: List[Dict[str, Any]]
    category_normalization_differences: List[Dict[str, Any]]
    missing_evidence_items: List[Dict[str, Any]]
    unresolved_questions: List[str]

    # Node 5: Unified timeline & separated investigation vs processing timelines
    timeline: List[Dict[str, Any]]
    timelines: Dict[str, List[Dict[str, Any]]]
    report_generated_at: str
    pending_report_code: str

    # Node 6: Transparent risk synthesis
    risk_synthesis: Dict[str, Any]

    # Node 7: Structured report & officer-review checklist
    overall_classification: str
    report_title: str
    structured_report: Dict[str, Any]
    markdown_content: str
    orchestrator_handoff: Dict[str, Any]

    # Node 8: Persistence & Trace
    persistence_ready: bool
    persistence_summary: Dict[str, Any]
    node_trace: List[Dict[str, Any]]
