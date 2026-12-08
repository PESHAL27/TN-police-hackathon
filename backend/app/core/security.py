from enum import Enum
from pathlib import Path
from typing import Optional
from fastapi import Header, HTTPException, status


class OfficerRole(str, Enum):
    """Role definitions prepared for future JWT/SSO RBAC enforcement."""

    SUPERVISORY_NODAL = "Supervisory Nodal Officer"
    SENIOR_INVESTIGATOR = "Senior Investigating Officer"
    CASE_INVESTIGATOR = "Case Investigator"
    THREAT_ANALYST = "Threat & OSINT Analyst"


ALLOWED_UPLOAD_EXTENSIONS = {".csv", ".xlsx"}
ALLOWED_UPLOAD_MIMES = {
    ".csv": {"text/csv", "application/csv", "application/vnd.ms-excel", "text/plain", "application/octet-stream"},
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
        "application/octet-stream",
    },
}


def sanitize_filename(filename: str) -> str:
    """Strip directory components and unsafe characters from uploaded filenames."""
    base = Path(filename or "upload").name
    cleaned = "".join(ch if ch.isalnum() or ch in {".", "_", "-"} else "_" for ch in base)
    return cleaned or "upload"


def validate_upload_metadata(filename: str, content_type: Optional[str], size_bytes: int, max_bytes: int) -> str:
    """Validate extension, MIME type, and file size for complaint dataset uploads."""
    if not filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must include a valid filename.",
        )

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Only .csv and .xlsx files are permitted.",
        )

    if size_bytes <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    if size_bytes > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).",
        )

    if content_type:
        mime_lower = content_type.split(";")[0].strip().lower()
        allowed_mimes = ALLOWED_UPLOAD_MIMES.get(ext, set())
        if mime_lower not in allowed_mimes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"MIME type '{mime_lower}' does not match expected format for '{ext}'.",
            )

    return ext


ALLOWED_PAYMENT_REVIEW_ROLES = {
    OfficerRole.SUPERVISORY_NODAL.value,
    OfficerRole.SENIOR_INVESTIGATOR.value,
    OfficerRole.CASE_INVESTIGATOR.value,
}

ALLOWED_PAYMENT_EVIDENCE_ROLES = {
    OfficerRole.SUPERVISORY_NODAL.value,
    OfficerRole.SENIOR_INVESTIGATOR.value,
    OfficerRole.CASE_INVESTIGATOR.value,
    OfficerRole.THREAT_ANALYST.value,
}


def get_actor_context(
    x_officer_badge: Optional[str] = Header(default="TN-CCW-4092"),
    x_officer_role: Optional[str] = Header(default=OfficerRole.SENIOR_INVESTIGATOR.value),
) -> dict:
    """
    Lightweight actor context dependency prepared for future JWT / Police SSO RBAC.
    Currently reads optional headers with safe defaults for local development.
    """
    return {
        "badge_number": (x_officer_badge or "").strip() if x_officer_badge is not None else "TN-CCW-4092",
        "role": (x_officer_role or "").strip() if x_officer_role is not None else OfficerRole.SENIOR_INVESTIGATOR.value,
    }


def require_payment_evidence_access(
    x_officer_badge: Optional[str] = Header(default="TN-CCW-4092"),
    x_officer_role: Optional[str] = Header(default=OfficerRole.SENIOR_INVESTIGATOR.value),
) -> dict:
    """Enforce authorized officer badge and role before accessing payment evidence records."""
    badge = (x_officer_badge or "").strip()
    role = (x_officer_role or "").strip()
    if not badge or role not in ALLOWED_PAYMENT_EVIDENCE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized access to restricted payment intelligence evidence.",
        )
    return {"badge_number": badge, "role": role}


def require_payment_officer_review_access(
    x_officer_badge: Optional[str] = Header(default="TN-CCW-4092"),
    x_officer_role: Optional[str] = Header(default=OfficerRole.SENIOR_INVESTIGATOR.value),
) -> dict:
    """Enforce authorized investigating officer role before recording verification decisions."""
    badge = (x_officer_badge or "").strip()
    role = (x_officer_role or "").strip()
    if not badge or role not in ALLOWED_PAYMENT_REVIEW_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authorized investigating officers may verify or modify payment findings.",
        )
    return {"badge_number": badge, "role": role}
