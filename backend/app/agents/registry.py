from typing import Dict, List

SIX_AGENT_DEFINITIONS: List[Dict] = [
    {
        "agent_id": "agent-1",
        "number": 1,
        "name": "Chief Intelligence Orchestrator",
        "role": "Coordinates investigation plans, delegates tasks, and consolidates findings",
        "responsibilities": [
            "Receive investigation tasks and officer instructions",
            "Create structured multi-agent investigation plans",
            "Delegate subtasks and monitor execution status",
            "Combine agent results into final intelligence reports",
        ],
        "execution_mode": "deterministic_orchestrator",
    },
    {
        "agent_id": "agent-2",
        "number": 2,
        "name": "Complaint Intelligence",
        "role": "Structures complaint narratives and extracts cybercrime entities",
        "responsibilities": [
            "Process complaint descriptions and uploaded datasets",
            "Identify cybercrime categories and fraud patterns",
            "Extract phone numbers, emails, UPI IDs, URLs, and domains",
        ],
        "execution_mode": "deterministic_baseline",
    },
    {
        "agent_id": "agent-3",
        "number": 3,
        "name": "Threat Intelligence",
        "role": "Correlates extracted IOCs against threat feeds and cross-case clusters",
        "responsibilities": [
            "Analyse threat indicators and domain overlaps",
            "Correlate indicators across authorised intelligence sources",
            "Discover relationships across multi-district complaints",
        ],
        "execution_mode": "deterministic_correlation",
    },
    {
        "agent_id": "agent-4",
        "number": 4,
        "name": "Website Investigation",
        "role": "Collects domain, DNS, SSL, and suspicious website intelligence",
        "responsibilities": [
            "Inspect suspicious URLs and domain registration metadata",
            "Examine DNS records and TLS certificate chains",
            "Prepare structured website investigation findings",
        ],
        "execution_mode": "deterministic_passive",
    },
    {
        "agent_id": "agent-5",
        "number": 5,
        "name": "Payment Intelligence & Risk",
        "role": "Traces repeated payment identifiers and computes case risk scores",
        "responsibilities": [
            "Correlate repeated UPI handles and bank IFSC identifiers",
            "Detect suspicious mule payment patterns",
            "Calculate case risk scores and prioritise fraud networks",
        ],
        "execution_mode": "deterministic_passive",
    },
    {
        "agent_id": "agent-6",
        "number": 6,
        "name": "Classification & Reporting",
        "role": "Classifies cases, compiles summaries, and prepares draft notices",
        "responsibilities": [
            "Classify investigation outcomes and consolidate findings",
            "Generate structured investigation reports and summaries",
            "Prepare draft Section 79(3)(b) notices for officer review",
        ],
        "execution_mode": "deterministic_passive",
    },
]
