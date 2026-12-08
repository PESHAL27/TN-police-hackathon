from typing import List, Optional
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    ComplaintCreate,
    ComplaintResponse,
    ComplaintUploadResponse,
)
from app.services.complaint_service import create_single_complaint
from app.services.complaint_upload_service import process_complaint_upload

router = APIRouter(prefix="/complaints", tags=["Complaints"])


@router.post("/upload", response_model=ComplaintUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_complaints_dataset(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> ComplaintUploadResponse:
    client_ip = request.client.host if request.client else None
    return await process_complaint_upload(db=db, upload_file=file, actor_context=actor, ip_address=client_ip)


@router.get("", response_model=List[ComplaintResponse])
def list_complaints(
    district: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> List[ComplaintResponse]:
    repo = CyberPatrolRepository(db)
    return repo.list_complaints(
        district=district,
        priority=priority,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/{complaint_id}", response_model=ComplaintResponse)
def get_complaint(complaint_id: str, db: Session = Depends(get_db)) -> ComplaintResponse:
    repo = CyberPatrolRepository(db)
    complaint = repo.get_complaint(complaint_id)
    if not complaint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Complaint '{complaint_id}' not found.",
        )
    return complaint


@router.post("", response_model=ComplaintResponse, status_code=status.HTTP_201_CREATED)
def register_complaint(
    request: Request,
    payload: ComplaintCreate,
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> ComplaintResponse:
    client_ip = request.client.host if request.client else None
    return create_single_complaint(db=db, payload=payload, actor_context=actor, ip_address=client_ip)
