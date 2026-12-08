import re
from typing import Optional


def mask_phone(value: Optional[str]) -> Optional[str]:
    """Mask phone numbers preserving only prefix and last 2 digits."""
    if not value:
        return value
    digits = re.sub(r"\s+", "", value.strip())
    if len(digits) <= 4:
        return "****"
    return f"{digits[:-5]}***{digits[-2:]}"


def mask_email(value: Optional[str]) -> Optional[str]:
    """Mask email local-part while preserving domain for threat correlation."""
    if not value or "@" not in value:
        return value
    local, domain = value.split("@", 1)
    if len(local) <= 2:
        masked_local = f"{local[0]}*" if local else "*"
    else:
        masked_local = f"{local[:2]}***"
    return f"{masked_local}@{domain}"


def mask_bank_account(value: Optional[str]) -> Optional[str]:
    """Mask bank account digits keeping IFSC or last 4 digits only."""
    if not value:
        return value
    cleaned = value.strip()
    if len(cleaned) <= 4:
        return f"****{cleaned}"
    return f"****{cleaned[-4:]}"


def mask_upi(value: Optional[str]) -> Optional[str]:
    """Mask personal UPI prefix partially while keeping PSP handle visible."""
    if not value or "@" not in value:
        return value
    handle, psp = value.strip().split("@", 1)
    if len(handle) <= 3:
        return f"{handle[0]}**@{psp}"
    return f"{handle[:3]}***@{psp}"
