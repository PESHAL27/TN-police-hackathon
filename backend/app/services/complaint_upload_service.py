import io
import re
import uuid
from typing import Dict, List, Optional, Tuple

import pandas as pd
from fastapi import HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import sanitize_filename, validate_upload_metadata
from app.models.domain import Complaint, ComplaintImportBatch
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import ComplaintUploadResponse, InvalidRowReport
from app.services.audit_service import record_audit_event
from app.utils.masking import mask_phone, mask_upi

# Flexible column-mapping dictionary supporting varying NCRP / station spreadsheet headers
COLUMN_SYNONYMS: Dict[str, List[str]] = {
    "ncrp_ack_no": [
        "ncrp_ack_no",
        "acknowledgement_no",
        "acknowledgement_number",
        "ack_no",
        "ack_number",
        "ncrp_ref",
        "complaint_ref",
        "reference_no",
    ],
    "district": ["district", "complainant_district", "unit_district", "city", "police_district"],
    "category": [
        "category",
        "complaint_category",
        "scam_type",
        "crime_type",
        "fraud_type",
        "type",
    ],
    "channel": ["channel", "source_channel", "intake_channel", "reporting_channel"],
    "loss_amount_inr": [
        "loss_amount_inr",
        "loss_inr",
        "loss_amount",
        "amount_lost",
        "amount",
        "financial_loss",
    ],
    "summary": ["summary", "description", "complaint_summary", "narrative", "remarks"],
    "suspect_domain": [
        "suspect_domain",
        "suspect_url",
        "suspect_url_or_domain",
        "domain",
        "url",
        "website",
    ],
    "suspect_upi": ["suspect_upi", "suspect_upi_account", "upi_id", "upi", "payment_handle"],
    "contact_info": ["contact", "phone", "mobile", "complainant_phone"],
    "priority": ["priority", "severity", "risk_level"],
}

REQUIRED_CANONICAL_COLUMNS = {"ncrp_ack_no", "district", "category"}


def _normalize_header(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", str(raw).strip().lower()).strip("_")
    return cleaned


def resolve_column_mapping(raw_columns: List[str]) -> Dict[str, str]:
    """Map spreadsheet header names to canonical backend fields flexibly."""
    normalized_lookup = {_normalize_header(col): str(col) for col in raw_columns}
    resolved: Dict[str, str] = {}

    for canonical, aliases in COLUMN_SYNONYMS.items():
        for alias in aliases:
            if alias in normalized_lookup:
                resolved[canonical] = normalized_lookup[alias]
                break

    missing = REQUIRED_CANONICAL_COLUMNS - set(resolved.keys())
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Missing required column(s): {', '.join(sorted(missing))}. "
                f"Detected headers: {', '.join(str(c) for c in raw_columns)}"
            ),
        )
    return resolved


def _parse_loss_amount(raw_val) -> Optional[float]:
    if raw_val is None or pd.isna(raw_val):
        return 0.0
    if isinstance(raw_val, (int, float)):
        return float(raw_val) if raw_val >= 0 else None
    text = re.sub(r"[₹,\s]", "", str(raw_val).strip())
    if not text:
        return 0.0
    try:
        num = float(text)
        return num if num >= 0 else None
    except ValueError:
        return None


def _parse_dataframe(raw_bytes: bytes, ext: str) -> pd.DataFrame:
    if ext == ".csv":
        try:
            return pd.read_csv(io.BytesIO(raw_bytes), dtype=str, keep_default_na=True)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unable to parse CSV file: {exc}",
            ) from exc

    # Verify XLSX ZIP magic header before handing to OpenPyXL
    if not raw_bytes.startswith(b"PK"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid XLSX file signature.",
        )
    try:
        return pd.read_excel(io.BytesIO(raw_bytes), engine="openpyxl", dtype=str)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to parse XLSX workbook: {exc}",
        ) from exc


async def process_complaint_upload(
    db: Session,
    upload_file: UploadFile,
    actor_context: dict,
    ip_address: Optional[str] = None,
) -> ComplaintUploadResponse:
    settings = get_settings()
    raw_bytes = await upload_file.read()
    ext = validate_upload_metadata(
        filename=upload_file.filename or "",
        content_type=upload_file.content_type,
        size_bytes=len(raw_bytes),
        max_bytes=settings.max_upload_bytes,
    )

    df = _parse_dataframe(raw_bytes, ext)
    if df.empty and len(df.columns) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded spreadsheet contains no columns or data.",
        )

    col_map = resolve_column_mapping(list(df.columns))

    # Preserve original file securely on disk with UUID prefix
    safe_original = sanitize_filename(upload_file.filename or f"upload{ext}")
    batch_code = f"BATCH-{uuid.uuid4().hex[:8].upper()}"
    stored_filename = f"{batch_code}_{safe_original}"
    destination = settings.upload_path / stored_filename
    destination.write_bytes(raw_bytes)

    repo = CyberPatrolRepository(db)
    batch = ComplaintImportBatch(
        batch_code=batch_code,
        original_filename=safe_original,
        stored_filename=stored_filename,
        file_extension=ext,
        file_size_bytes=len(raw_bytes),
        total_rows=int(len(df)),
        uploaded_by_badge=actor_context.get("badge_number", "TN-CCW-4092"),
    )
    repo.create_import_batch(batch)

    imported_count = 0
    duplicate_count = 0
    invalid_reports: List[InvalidRowReport] = []
    seen_acks_in_file = set()

    def _cell(row, canonical_key: str) -> str:
        col_name = col_map.get(canonical_key)
        if not col_name:
            return ""
        val = row.get(col_name)
        if val is None or pd.isna(val):
            return ""
        return str(val).strip()

    for idx, row in df.iterrows():
        row_num = int(idx) + 2  # Account for 1-indexed header row
        ack_no = _cell(row, "ncrp_ack_no")
        district = _cell(row, "district")
        category = _cell(row, "category")

        if not ack_no or not district or not category:
            invalid_reports.append(
                InvalidRowReport(
                    row_number=row_num,
                    reason="Missing required value in ncrp_ack_no, district, or category.",
                    raw_ack_no=ack_no or None,
                )
            )
            continue

        loss_amount = _parse_loss_amount(
            row.get(col_map["loss_amount_inr"]) if "loss_amount_inr" in col_map else 0.0
        )
        if loss_amount is None:
            invalid_reports.append(
                InvalidRowReport(
                    row_number=row_num,
                    reason="Invalid negative or non-numeric loss amount.",
                    raw_ack_no=ack_no,
                )
            )
            continue

        if ack_no in seen_acks_in_file or repo.get_complaint_by_ack(ack_no) is not None:
            duplicate_count += 1
            continue

        seen_acks_in_file.add(ack_no)
        complaint = Complaint(
            complaint_code=repo.next_complaint_code(),
            ncrp_ack_no=ack_no,
            district=district,
            category=category,
            channel=_cell(row, "channel") or "NCRP Upload",
            loss_amount_inr=loss_amount,
            summary=_cell(row, "summary"),
            victim_reference="Masked Batch Record",
            masked_contact=mask_phone(_cell(row, "contact_info")) if _cell(row, "contact_info") else None,
            suspect_domain=_cell(row, "suspect_domain") or None,
            suspect_upi=mask_upi(_cell(row, "suspect_upi")) if _cell(row, "suspect_upi") else None,
            priority=_cell(row, "priority") or "Medium",
            triage_status="Imported via Batch Upload",
            source_batch_id=batch.id,
        )
        repo.create_complaint(complaint)
        imported_count += 1

    batch.imported_rows = imported_count
    batch.duplicate_rows = duplicate_count
    batch.invalid_rows = len(invalid_reports)

    record_audit_event(
        db=db,
        actor_context=actor_context,
        action="UPLOAD_COMPLAINT_DATASET",
        resource_type="complaint_import_batch",
        resource_id=batch_code,
        detail=f"File={safe_original}, imported={imported_count}, duplicates={duplicate_count}, invalid={len(invalid_reports)}",
        ip_address=ip_address,
    )
    db.commit()

    return ComplaintUploadResponse(
        batch_code=batch_code,
        original_filename=safe_original,
        stored_filename=stored_filename,
        total_rows=int(len(df)),
        imported_rows=imported_count,
        duplicate_rows=duplicate_count,
        invalid_rows=len(invalid_reports),
        column_mapping_used=col_map,
        invalid_row_details=invalid_reports,
    )
