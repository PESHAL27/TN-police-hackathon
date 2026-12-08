from typing import Any, Dict, List, Optional, TypedDict


class WebsiteInvestigationState(TypedDict, total=False):
    """Typed LangGraph state flowing through all 12 nodes of the Website Investigation Agent."""

    # Node 1: Inputs & validation
    complaints_snapshot: List[Dict[str, Any]]
    cases_snapshot: List[Dict[str, Any]]
    stored_indicators_snapshot: List[Dict[str, Any]]
    stored_websites_snapshot: List[Dict[str, Any]]
    raw_website_inputs: List[Dict[str, Any]]
    processing_mode: str  # "deterministic_passive"
    llm_status: Dict[str, Any]
    is_valid: bool
    validation_errors: List[str]

    # Node 2: URL & Domain Normalization
    normalized_websites: List[Dict[str, Any]]
    duplicate_urls_collapsed: int

    # Node 3: Passive Domain Intelligence
    passive_intel_summary: Dict[str, Any]
    passive_intel_by_domain: Dict[str, Dict[str, Any]]

    # Node 4: Website Pattern Analysis
    domain_patterns_map: Dict[str, List[Dict[str, Any]]]
    detected_patterns: List[Dict[str, Any]]

    # Node 5: Cross-Complaint Website Correlation & Domain Aggregation
    website_correlations: List[Dict[str, Any]]
    investigated_domains: List[Dict[str, Any]]

    # Node 6: Website Risk Assessment
    domain_risk_map: Dict[str, Dict[str, Any]]
    overall_risk_assessment: Dict[str, Any]

    # Node 7: Findings & Orchestrator handoff
    findings: List[Dict[str, Any]]
    orchestrator_handoff: Dict[str, Any]

    # Node 8 / Node 12: Validation & Persistence
    persistence_ready: bool
    persistence_summary: Dict[str, Any]
    node_trace: List[Dict[str, Any]]

    # Enhanced Agent 4 Execution Flags & Snapshots
    enable_browser_inspection: bool
    enable_domain_lookups: bool
    enable_blacklist_checks: bool
    target_url: Optional[str]
    threat_records_snapshot: List[Dict[str, Any]]

    # Safety & Controlled Browser Inspection
    url_safety_results: List[Dict[str, Any]]
    safe_inspection_targets: List[Dict[str, Any]]
    blocked_urls: List[Dict[str, Any]]
    inspections: List[Dict[str, Any]]
    inspections_by_domain: Dict[str, Dict[str, Any]]
    extracted_contents_by_domain: Dict[str, Dict[str, Any]]
    screenshots: List[Dict[str, Any]]

    # Blacklist & Payment Indicators & Classification
    blacklist_results_by_domain: Dict[str, List[Dict[str, Any]]]
    blacklist_summary: Dict[str, Any]
    payment_extractions_by_domain: Dict[str, Dict[str, Any]]
    classifications: List[Dict[str, Any]]
    classifications_by_domain: Dict[str, Dict[str, Any]]
