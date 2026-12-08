from typing import Optional
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.domain import AuditLog, OfficerAccount
from app.repositories.base_repo import CyberPatrolRepository


def record_audit_event(
    db: Session,
    actor_context: dict,
    action: str,
    resource_type: str,
    resource_id: str,
    detail: str = "",
    ip_address: Optional[str] = None,
) -> AuditLog:
    """Persist an operational audit log entry."""
    badge = actor_context.get("badge_number", "TN-CCW-4092")
    role = actor_context.get("role", "Senior Investigating Officer")
    actor = db.scalar(select(OfficerAccount).where(OfficerAccount.badge_number == badge))

    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_badge=badge,
        actor_role=role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        detail=detail,
    )
    repo = CyberPatrolRepository(db)
    return repo.add_audit_log(entry)
