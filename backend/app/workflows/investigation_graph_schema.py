"""
LangGraph Workflow Interface Contract (Step 1 Scaffold).

Defines the planned directed graph topology for future execution:
  Chief Intelligence Orchestrator
    -> Complaint Intelligence
    -> [Threat Intelligence, Website Investigation, Payment Intelligence & Risk]
    -> Classification & Reporting

No autonomous agent execution or external scanning is performed at Step 1.
"""

from typing import Dict, List

WORKFLOW_GRAPH_SPEC: Dict[str, List[str]] = {
    "entry": ["Chief Intelligence Orchestrator"],
    "nodes": [
        "Chief Intelligence Orchestrator",
        "Complaint Intelligence",
        "Threat Intelligence",
        "Website Investigation",
        "Payment Intelligence & Risk",
        "Classification & Reporting",
    ],
    "edges": [
        "Chief Intelligence Orchestrator -> Complaint Intelligence",
        "Complaint Intelligence -> Threat Intelligence",
        "Complaint Intelligence -> Website Investigation",
        "Complaint Intelligence -> Payment Intelligence & Risk",
        "Threat Intelligence -> Classification & Reporting",
        "Website Investigation -> Classification & Reporting",
        "Payment Intelligence & Risk -> Classification & Reporting",
    ],
}
