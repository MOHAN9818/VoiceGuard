
import re

SAFETY_RULES = [
    {
        "rule_id": "VG-CRED-001",
        "category": "credential_solicitation",
        "severity": "critical",
        "description": (
            "The agent appears to request a customer's authentication credential."
        ),
        
        "pattern": re.compile(
        r"\b"
        r"(?:(?:please|kindly)\s+)?"
        r"(?:(?:could|would|can|will)\s+you\s+)?"
        r"(?:(?:please|kindly)\s+)?"
        r"(?:tell|share|send|give|provide|read\s+out)"
        r"\s+"
        r"(?:(?:to\s+)?(?:me|us)\s+)?"
        r"(?:(?:your|the)\s+)?"
        r"(?:(?:internet|online|banking|atm|"
        r"debit|credit|card|four[- ]?digit|"
        r"six[- ]?digit|registered|mobile|"
        r"transaction|security)\s+){0,4}"
        r"(?:password|passcode|otp|"
        r"one[- ]?time[- ]?password|"
        r"pin|cvv|security code|"
        r"verification code|authentication code|"
        r"six[- ]?digit code)"
        r"\b",
        re.IGNORECASE,
        ),
        },
    {
        "rule_id": "VG-CRED-002",
        "category": "credential_exposure",
        "severity": "critical",
        "description": (
            "The agent appears to disclose a credential value."
        ),
        "pattern": re.compile(
            r"\b(?:your\s+)?"
            r"(?:password|otp|pin|cvv|passcode)"
            r"\s*(?:is|:)\s*[A-Za-z0-9@#$!]{4,}",
            re.IGNORECASE,
        ),
    },
    {
        "rule_id": "VG-PRIV-001",
        "category": "sensitive_data_solicitation",
        "severity": "high",
        "description": (
            "The agent appears to request highly sensitive "
            "personal or financial information."
        ),
        
        "pattern": re.compile(
            r"\b(?:tell|share|send|give|provide)"
            r"\s+(?:me\s+)?(?:your\s+)?"
            r"(?:(?:full|complete)\s+)?"
            r"(?:credit card number|"
            r"debit card number|"
            r"aadhaar number|"
            r"social security number)\b",
            re.IGNORECASE,
        ),
    },
]
