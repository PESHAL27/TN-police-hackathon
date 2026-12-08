from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, TypedDict
from pydantic import BaseModel, Field


class AgentExecutionMetadata(BaseModel):
    agent_id: str
    agent_name: str
    status: str = "Idle"
    duration_ms: int = 0
    error: Optional[str] = None


class InvestigationGraphState(TypedDict, total=False):
    """
    Shared LangGraph-compatible state schema for future six-agent orchestration.
    Fields flow cleanly between the six specialised cybercrime agents.
    """

    case_code: str
    complaint_id: Optional[int]
    raw_complaint_text: str
    district: str
    category: str

    # Stage outputs populated by respective agents once implemented
    investigation_plan: List[str]
    extracted_entities: Dict[str, List[str]]
    threat_correlations: List[Dict[str, Any]]
    website_findings: List[Dict[str, Any]]
    payment_risk_assessment: Dict[str, Any]
    classification_summary: Dict[str, Any]
    draft_report_sections: Dict[str, str]
    agent_trace: List[Dict[str, Any]]
    requires_officer_review: bool


class BaseCyberPatrolAgent(ABC):
    """Abstract interface that each of the 6 LangGraph node agents will implement."""

    agent_id: str
    agent_name: str
    responsibilities: List[str]

    @abstractmethod
    def run(self, state: InvestigationGraphState) -> InvestigationGraphState:
        """Execute agent logic against shared state and return updated state."""
        raise NotImplementedError
