from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import HealthResponse, SystemStatusResponse

router = APIRouter(tags=["System"])


def _check_db_connection(db: Session) -> bool:
    try:
        db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    db_ok = _check_db_connection(db)
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        database_connected=db_ok,
        timestamp=datetime.now(timezone.utc),
    )


@router.get("/system/status", response_model=SystemStatusResponse)
def system_status(db: Session = Depends(get_db)) -> SystemStatusResponse:
    settings = get_settings()
    db_ok = _check_db_connection(db)
    repo = CyberPatrolRepository(db)
    counts = repo.get_system_counts() if db_ok else {}
    db_backend = "sqlite" if settings.database_url.startswith("sqlite") else "postgresql"

    return SystemStatusResponse(
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        database_backend=db_backend,
        database_connected=db_ok,
        agents_execution_mode="standby",
        counts=counts,
    )
