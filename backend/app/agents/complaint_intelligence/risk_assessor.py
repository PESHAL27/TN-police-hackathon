from typing import Dict, List


CATEGORY_BASE_RISK: Dict[str, int] = {
    "Loan App Fraud": 25,
    "OTP Fraud": 22,
    "Investment Fraud": 22,
    "UPI Fraud": 18,
    "QR Code Fraud": 18,
    "Job Fraud": 16,
    "Cryptocurrency Fraud": 16,
    "Online Shopping Fraud": 12,
    "Social Media Fraud": 14,
    "Cyber Bullying": 15,
    "Other / Unclassified": 8,
}


def detect_missing_information(
    summary_text: str,
    loss_amount_inr: float,
    channel: str,
    indicators: List[Dict],
) -> List[str]:
    """Identify evidentiary details helpful for investigation that are missing from the complaint."""
    missing: List[str] = []
    ind_types = {ind["indicator_type"] for ind in indicators}

    if len((summary_text or "").strip()) < 25:
        missing.append("Detailed chronological narrative of the incident")
    if "Transaction ID" not in ind_types and loss_amount_inr > 0:
        missing.append("Bank/UPI transaction reference (UTR / RRN / Order ID)")
    if "UPI ID" not in ind_types and "Bank Account" not in ind_types and loss_amount_inr > 0:
        missing.append("Beneficiary payment identifier (UPI ID, bank account, or IFSC)")
    if "URL" not in ind_types and "Domain" not in ind_types:
        missing.append("Suspect website URL, domain name, or APK source link (if applicable)")
    if "Phone Number" not in ind_types and "Email Address" not in ind_types and "Social Media" not in ind_types:
        missing.append("Suspect contact channel (phone number, email, or social media handle)")
    if not channel or not channel.strip():
        missing.append("Complaint intake channel / source reference")

    return missing


def assess_preliminary_risk(
    loss_amount_inr: float,
    predicted_category: str,
    indicators: List[Dict],
    fraud_patterns: List[Dict],
    missing_information: List[str],
) -> Dict:
    """
    Explainable additive preliminary risk scoring rubric (0-100).
    Explicitly labelled as a preliminary analytical assessment, not an official police determination.
    """
    factors: List[Dict] = []
    total_score = 0

    # 1. Reported financial loss (max 35 pts)
    if loss_amount_inr >= 500000:
        loss_pts = 35
        loss_reason = f"Reported loss ₹{loss_amount_inr:,.0f} (>= ₹5,00,000)"
    elif loss_amount_inr >= 100000:
        loss_pts = 26
        loss_reason = f"Reported loss ₹{loss_amount_inr:,.0f} (₹1,00,000 – ₹4,99,999)"
    elif loss_amount_inr >= 25000:
        loss_pts = 16
        loss_reason = f"Reported loss ₹{loss_amount_inr:,.0f} (₹25,000 – ₹99,999)"
    elif loss_amount_inr > 0:
        loss_pts = 8
        loss_reason = f"Reported loss ₹{loss_amount_inr:,.0f} (> ₹0)"
    else:
        loss_pts = 0
        loss_reason = "No financial loss reported"
    total_score += loss_pts
    factors.append({"factor": "Reported Financial Loss", "points": loss_pts, "detail": loss_reason})

    # 2. Cybercrime category baseline (max 25 pts)
    cat_pts = CATEGORY_BASE_RISK.get(predicted_category, 8)
    total_score += cat_pts
    factors.append(
        {
            "factor": "Suspected Cybercrime Category",
            "points": cat_pts,
            "detail": f"Baseline severity weight for '{predicted_category}'",
        }
    )

    # 3. Presence & diversity of indicators (max 20 pts)
    unique_types = len({ind["indicator_type"] for ind in indicators})
    ind_pts = min(20, len(indicators) * 4 + unique_types * 2)
    total_score += ind_pts
    factors.append(
        {
            "factor": "Extracted Indicator Count & Diversity",
            "points": ind_pts,
            "detail": f"{len(indicators)} indicator(s) across {unique_types} type(s)",
        }
    )

    # 4. Fraud MO patterns (max 15 pts)
    pattern_pts = min(15, len(fraud_patterns) * 5)
    total_score += pattern_pts
    factors.append(
        {
            "factor": "Fraud Modus Operandi Patterns",
            "points": pattern_pts,
            "detail": f"{len(fraud_patterns)} fraud pattern(s) matched",
        }
    )

    # 5. Evidence completeness bonus (max 5 pts)
    completeness_pts = 5 if len(missing_information) <= 1 else (2 if len(missing_information) <= 3 else 0)
    total_score += completeness_pts
    factors.append(
        {
            "factor": "Evidence Completeness",
            "points": completeness_pts,
            "detail": f"{len(missing_information)} missing information item(s) flagged",
        }
    )

    capped_score = max(0, min(100, total_score))
    if capped_score >= 80:
        risk_level = "Critical"
    elif capped_score >= 60:
        risk_level = "High"
    elif capped_score >= 35:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    explanation = (
        f"Preliminary score {capped_score}/100 ({risk_level}) derived via documented additive rubric "
        f"combining financial loss ({loss_pts}), category baseline ({cat_pts}), "
        f"extracted indicators ({ind_pts}), fraud patterns ({pattern_pts}), and completeness ({completeness_pts})."
    )

    return {
        "risk_level": risk_level,
        "risk_score": capped_score,
        "scoring_method": "documented_additive_rubric_v1",
        "contributing_factors": factors,
        "explanation": explanation,
        "missing_information": missing_information,
        "assessment_disclaimer": "Preliminary analytical assessment based on unverified complaint data; not an official police determination.",
    }
