from typing import Dict, List, Optional

SUPPORTED_CATEGORIES = [
    "UPI Fraud",
    "OTP Fraud",
    "Investment Fraud",
    "Loan App Fraud",
    "QR Code Fraud",
    "Online Shopping Fraud",
    "Job Fraud",
    "Social Media Fraud",
    "Cyber Bullying",
    "Cryptocurrency Fraud",
    "Other / Unclassified",
]

CATEGORY_RULES: Dict[str, List[str]] = {
    "Loan App Fraud": [
        "loan",
        "instant credit",
        "instant loan",
        "nbfc",
        "repayment",
        "harassment",
        "loan app",
        "apk",
        "credit limit",
    ],
    "QR Code Fraud": [
        "qr code",
        "scan qr",
        "qr",
        "olx",
        "quikr",
        "receive money",
        "scan to receive",
    ],
    "OTP Fraud": [
        "otp",
        "one time password",
        "kyc",
        "cvv",
        "pin",
        "electricity",
        "tneb",
        "disconnection",
        "card details",
        "sim swap",
        "anydesk",
        "teamviewer",
    ],
    "UPI Fraud": [
        "upi",
        "collect request",
        "gpay",
        "google pay",
        "phonepe",
        "paytm",
        "bhim",
        "refund",
        "vpa",
    ],
    "Investment Fraud": [
        "investment",
        "trading",
        "stock",
        "intraday",
        "ipo",
        "guaranteed return",
        "profit",
        "demat",
        "portfolio",
        "double money",
    ],
    "Cryptocurrency Fraud": [
        "crypto",
        "cryptocurrency",
        "bitcoin",
        "usdt",
        "binance",
        "blockchain",
        "wallet",
        "mining",
        "token",
    ],
    "Job Fraud": [
        "job",
        "recruitment",
        "interview",
        "offer letter",
        "part-time",
        "work from home",
        "registration fee",
        "data entry",
        "task scam",
    ],
    "Online Shopping Fraud": [
        "shopping",
        "e-commerce",
        "parcel",
        "courier",
        "delivery",
        "order",
        "flipkart",
        "amazon",
        "cash on delivery",
        "discount",
    ],
    "Social Media Fraud": [
        "instagram",
        "facebook",
        "telegram",
        "whatsapp account",
        "impersonation",
        "fake profile",
        "hacked account",
        "friend request",
    ],
    "Cyber Bullying": [
        "bullying",
        "harass",
        "morphed",
        "blackmail",
        "extortion",
        "defamation",
        "abusive",
        "stalking",
        "threaten",
    ],
}

FRAUD_PATTERN_DEFINITIONS = [
    {
        "pattern": "Urgency / Account Disconnection Lure",
        "keywords": ["urgent", "disconnect", "suspend", "blocked", "expire", "within 24 hours", "immediately"],
        "description": "Complaint narrative describes artificial urgency or threat of service suspension.",
    },
    {
        "pattern": "UPI Collect / Refund Deception",
        "keywords": ["collect request", "approve", "enter pin", "refund", "cashback", "scan qr"],
        "description": "Victim allegedly induced to approve a debit collect request or QR transfer under refund pretext.",
    },
    {
        "pattern": "Credential / OTP / Remote-Access Harvesting",
        "keywords": ["otp", "cvv", "kyc", "anydesk", "teamviewer", "screen share", "card number"],
        "description": "Complaint mentions sharing or entering OTP, card credentials, or remote screen-sharing tools.",
    },
    {
        "pattern": "Malicious APK / Unverified Link Sideloading",
        "keywords": [".apk", "apk", "download app", "http://", "https://", "sms link", "click link"],
        "description": "Complaint references an external link or sideloaded mobile application package.",
    },
    {
        "pattern": "Advance-Fee / Registration Charge Pattern",
        "keywords": ["registration fee", "processing fee", "verification charge", "security deposit", "tax fee"],
        "description": "Upfront fee payment requested prior to promised loan, job, or payout release.",
    },
    {
        "pattern": "Guaranteed High-Return Financial Lure",
        "keywords": ["guaranteed", "daily profit", "double", "vip group", "intraday", "roi", "mining"],
        "description": "Unrealistic guaranteed return or exclusive trading/crypto group solicitation.",
    },
]


def _normalize_reported_category(reported: Optional[str]) -> Optional[str]:
    if not reported:
        return None
    low = reported.strip().lower()
    mapping = {
        "loan app scams": "Loan App Fraud",
        "loan scam": "Loan App Fraud",
        "investment scams": "Investment Fraud",
        "cryptocurrency scams": "Cryptocurrency Fraud",
        "crypto ponzi": "Cryptocurrency Fraud",
        "fake kyc": "OTP Fraud",
        "job portal fraud": "Job Fraud",
        "upi refund scam": "UPI Fraud",
    }
    if low in mapping:
        return mapping[low]
    for cat in SUPPORTED_CATEGORIES:
        if cat.lower() == low:
            return cat
    return None


def classify_complaint(
    text: str,
    reported_category: Optional[str] = None,
    indicators: Optional[List[Dict]] = None,
) -> Dict:
    """
    Deterministic keyword + indicator classification across the 11 cybercrime categories.
    Does NOT fabricate statistically calibrated AI confidence: sets confidence_score=None,
    is_calibrated_confidence=False, and reports transparent rule_match_strength instead.
    """
    lower_text = (text or "").lower()
    scores: Dict[str, int] = {}
    matched_terms: Dict[str, List[str]] = {}

    for category, keywords in CATEGORY_RULES.items():
        hits = [kw for kw in keywords if kw in lower_text]
        if hits:
            scores[category] = len(hits) * 2
            matched_terms[category] = hits

    # Boost UPI Fraud only as weak tie-breaker if UPI IDs were extracted
    indicator_types = {ind["indicator_type"] for ind in (indicators or [])}
    if "UPI ID" in indicator_types and "UPI Fraud" in scores:
        scores["UPI Fraud"] += 1

    if not scores:
        normalized_reported = _normalize_reported_category(reported_category)
        if normalized_reported and normalized_reported != "Other / Unclassified":
            return {
                "predicted_category": normalized_reported,
                "confidence_score": None,
                "rule_match_strength": 0.0,
                "rule_strength_label": "Intake Fallback (No Narrative Rule Match)",
                "is_calibrated_confidence": False,
                "explanation": (
                    f"No specific fraud keywords matched in narrative; retained reported intake category '{normalized_reported}'. "
                    "No calibrated AI confidence score is available."
                ),
                "relevant_evidence": [f"Intake category field: {reported_category}"],
                "classification_method": "intake_category_fallback",
            }
        return {
            "predicted_category": "Other / Unclassified",
            "confidence_score": None,
            "rule_match_strength": 0.0,
            "rule_strength_label": "Unmatched",
            "is_calibrated_confidence": False,
            "explanation": (
                "Insufficient category-specific keywords or indicators in the complaint description. "
                "No calibrated AI confidence score is available."
            ),
            "relevant_evidence": [],
            "classification_method": "deterministic_keyword_and_indicator_rules",
        }

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    best_cat, best_score = ranked[0]
    total_score = sum(scores.values())
    hit_count = len(matched_terms.get(best_cat, []))

    # Transparent deterministic rule-match strength (NOT calibrated model confidence)
    rule_strength = round(
        min(0.95, max(0.35, (best_score / max(total_score, 1)) * 0.75 + min(hit_count * 0.06, 0.2))),
        2,
    )
    if hit_count >= 3 and rule_strength >= 0.75:
        strength_label = "Strong Rule Match (Deterministic)"
    elif hit_count >= 2 or rule_strength >= 0.55:
        strength_label = "Moderate Rule Match (Deterministic)"
    else:
        strength_label = "Weak Rule Match (Deterministic)"

    evidence = [f"Matched keyword '{kw}'" for kw in matched_terms.get(best_cat, [])]
    if "UPI ID" in indicator_types and best_cat in {"UPI Fraud", "Loan App Fraud", "QR Code Fraud"}:
        evidence.append("Extracted UPI payment handle from complaint")

    return {
        "predicted_category": best_cat,
        "confidence_score": None,
        "rule_match_strength": rule_strength,
        "rule_strength_label": strength_label,
        "is_calibrated_confidence": False,
        "explanation": (
            f"Classified as '{best_cat}' via deterministic keyword rules ({hit_count} matched term(s): "
            f"{', '.join(matched_terms.get(best_cat, []))}). "
            f"Rule-match strength is {rule_strength:.2f} ({strength_label}); not a statistically calibrated AI probability."
        ),
        "relevant_evidence": evidence,
        "classification_method": "deterministic_keyword_and_indicator_rules",
    }


def analyze_fraud_patterns(text: str) -> List[Dict]:
    """Identify recurring cybercrime modus operandi patterns from complaint text."""
    lower_text = (text or "").lower()
    detected: List[Dict] = []
    for item in FRAUD_PATTERN_DEFINITIONS:
        hits = [kw for kw in item["keywords"] if kw in lower_text]
        if hits:
            detected.append(
                {
                    "pattern_name": item["pattern"],
                    "matched_keywords": hits,
                    "description": item["description"],
                }
            )
    return detected
