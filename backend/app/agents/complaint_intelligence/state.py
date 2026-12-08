from typing import Any, Dict, List, Optional, TypedDict


class ComplaintIntelligenceState(TypedDict, total=False):
    """Typed LangGraph state flowing through all 8 nodes of the Complaint Intelligence Agent."""

    # Input metadata
    complaint_id: int
    complaint_code: str
    ncrp_ack_no: str
    district: str
    reported_category: str
    channel: str
    loss_amount_inr: float
    summary_text: str
    victim_reference: str
    existing_masked_contact: Optional[str]
    existing_suspect_domain: Optional[str]
    existing_suspect_upi: Optional[str]
    priority: str
    case_id: Optional[int]

    # Node 1: Validation
    is_valid: bool
    validation_errors: List[str]

    # Node 2: Understanding & LLM Status
    normalized_text: str
    extracted_keywords: List[str]
    missing_information: List[str]
    llm_status: Dict[str, Any]
    llm_notes: Optional[str]
    llm_usage: Optional[Dict[str, Any]]
    processing_mode: str  # "deterministic_baseline" or "llm_assisted"

    # Node 3: Classification
    classification: Dict[str, Any]

    # Node 4: Entity & Indicator Extraction
    extracted_indicators: List[Dict[str, Any]]

    # Node 5: Fraud Pattern Analysis
    fraud_patterns: List[Dict[str, Any]]

    # Node 6: Preliminary Risk Assessment
    risk_assessment: Dict[str, Any]

    # Node 7: Intelligence Summary & Orchestrator Handoff
    intelligence_summary: str
    orchestrator_handoff: Dict[str, Any]

    # Node 8: Result Validation & Persistence
    persistence_ready: bool
    persistence_summary: Dict[str, Any]
    node_trace: List[Dict[str, Any]]
