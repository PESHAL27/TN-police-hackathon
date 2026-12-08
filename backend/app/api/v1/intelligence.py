from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    IndicatorResponse,
    IntelligenceFindingResponse,
    ThreatRecordResponse,
)

router = APIRouter(prefix="/intelligence", tags=["Intelligence"])


@router.get("/indicators", response_model=List[IndicatorResponse])
def list_indicators(
    indicator_type: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[IndicatorResponse]:
    repo = CyberPatrolRepository(db)
    return repo.list_indicators(indicator_type=indicator_type, search=search)


@router.get("/threats", response_model=List[ThreatRecordResponse])
def list_threats(
    severity: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[ThreatRecordResponse]:
    repo = CyberPatrolRepository(db)
    return repo.list_threats(severity=severity)


@router.get("/findings", response_model=List[IntelligenceFindingResponse])
def list_findings(db: Session = Depends(get_db)) -> List[IntelligenceFindingResponse]:
    """Return structured cross-case findings derived from database threat & case records."""
    repo = CyberPatrolRepository(db)
    cases = repo.list_investigations(limit=20)
    threats = repo.list_threats()

    findings: List[IntelligenceFindingResponse] = []
    if cases:
        high_cases = [c.case_code for c in cases if c.risk_level in {"High", "Critical"}]
        if high_cases:
            findings.append(
                IntelligenceFindingResponse(
                    finding_id="DB-FND-01",
                    title="High-Risk Investigation Records Flagged in Database",
                    description=f"{len(high_cases)} investigation record(s) currently marked High/Critical risk in SQLite storage.",
                    related_case_ids=high_cases,
                    risk_level="High",
                    source="Database Query (Step 1 Foundation)",
                )
            )
    if threats:
        findings.append(
            IntelligenceFindingResponse(
                finding_id="DB-FND-02",
                title="Stored Threat Intelligence Indicators Available",
                description=f"{len(threats)} threat intelligence record(s) registered for future Threat Intelligence Agent correlation.",
                related_case_ids=[c.case_code for c in cases[:2]],
                risk_level=threats[0].severity,
                source="Database Query (Step 1 Foundation)",
            )
        )
    return findings
