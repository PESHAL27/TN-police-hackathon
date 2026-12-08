from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import ReportResponse

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("", response_model=List[ReportResponse])
def list_reports(
    category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[ReportResponse]:
    repo = CyberPatrolRepository(db)
    return repo.list_reports(category=category)


@router.get("/{report_id}", response_model=ReportResponse)
def get_report(report_id: str, db: Session = Depends(get_db)) -> ReportResponse:
    repo = CyberPatrolRepository(db)
    report = repo.get_report(report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' not found.",
        )
    return report
