from abc import ABC, abstractmethod
from typing import Any, Dict, List

from app.agents.payment_intelligence.payment_normalizer import (
    LOCAL_BANK_PREFIX_REFERENCE,
    LOCAL_PSP_REFERENCE,
)


class PassivePaymentIntelProvider(ABC):
    """
    Provider interface for future authorized bank/NPCI/CrPC-91 nodal integrations.
    In deterministic baseline mode, zero external bank, UPI, NPCI, or transaction
    verification requests are performed.
    """

    @abstractmethod
    def lookup_payment_context(
        self, normalized_item: Dict[str, Any], stored_payments: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Return strictly offline local metadata and explicit unavailability notices."""


class LocalBaselinePaymentProvider(PassivePaymentIntelProvider):
    """Offline deterministic provider using local PSP/IFSC reference maps only."""

    def provider_status(self) -> Dict[str, Any]:
        return {
            "provider_name": "LocalBaselinePaymentProvider",
            "mode": "deterministic_passive_baseline",
            "external_payment_apis_connected": False,
            "live_transactions_or_freezes_allowed": False,
            "sources": {
                "npci_upi_directory": {
                    "status": "unavailable",
                    "detail": "Live NPCI VPA / account-holder verification not connected.",
                },
                "bank_nodal_account_lookup": {
                    "status": "unavailable",
                    "detail": "Live bank KYC, balance, inflow, and lien/freeze status APIs not connected.",
                },
                "rbi_ifsc_directory": {
                    "status": "unavailable",
                    "detail": "External live RBI IFSC branch lookup not connected; local 4-letter prefix map only.",
                },
                "payment_gateway_settlement_logs": {
                    "status": "unavailable",
                    "detail": "External payment gateway UTR settlement tracing not connected.",
                },
            },
            "integrity_note": (
                "No live bank, UPI, NPCI, or payment-gateway queries were executed. "
                "Unavailable external data never confirms account ownership, inflows, or criminal liability."
            ),
        }

    def lookup_payment_context(
        self, normalized_item: Dict[str, Any], stored_payments: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        psp = normalized_item.get("psp_handle")
        prefix = normalized_item.get("bank_prefix")
        masked = (normalized_item.get("masked_value") or "").lower()

        psp_label = LOCAL_PSP_REFERENCE.get(psp) if psp else None
        bank_label = LOCAL_BANK_PREFIX_REFERENCE.get(prefix) if prefix else None

        matching_demo_rows = [
            p
            for p in stored_payments
            if p.get("is_demo_record")
            and masked
            and masked in (p.get("masked_identifier") or "").lower()
        ]

        return {
            "external_verification_available": False,
            "psp_reference_label": psp_label,
            "bank_prefix_label": bank_label,
            "demo_payment_records_matched": len(matching_demo_rows),
            "demo_labels_ignored": bool(matching_demo_rows),
            "note": (
                "Local reference metadata only. Demo 'Lien Marked (Sample)' or sample risk scores "
                "are excluded from analysis."
                if matching_demo_rows
                else "External bank/NPCI/UTR verification unavailable."
            ),
        }
