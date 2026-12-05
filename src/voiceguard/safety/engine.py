
import re

from voiceguard.safety.rules import SAFETY_RULES
from voiceguard.schemas import CallTranscript, SafetyAuditResult, SafetyFinding


# Negation expressions that can make a credential request safe.
NEGATORS = (
    r"never|"
    r"do\s+not|don't|dont|"
    r"must\s+not|mustn't|"
    r"should\s+not|shouldn't|"
    r"cannot|can\s+not|can't|"
    r"would\s+not|wouldn't|"
    r"will\s+not|won't|"
    r"am\s+not|is\s+not|isn't|are\s+not|aren't|"
    r"not\s+to"
)

# Sentence, clause and contrast boundaries.
# A negation must not carry across these boundaries.
CLAUSE_BOUNDARY = re.compile(
    r"[.!?;,\n]+|"
    r"\b(?:but|however|yet|nevertheless|instead|"
    r"although|though)\b",
    re.IGNORECASE,
)

# Negation directly before a request action:
# "Never share your OTP."
# "Please do not share your password."
# Recognize negation even when words such as
# "you should" or "I will" appear before it.
DIRECT_NEGATION = re.compile(
    rf"\b(?:{NEGATORS})"
    r"(?:\s+ever)?\s*$",
    re.IGNORECASE,
)

# Negation governing an indirect request:
# "I cannot ask you to share your OTP."
# "I do not recommend that you share your password."
# "I don't want you to provide your PIN."
NEGATED_GOVERNOR = re.compile(
    rf"\b(?:{NEGATORS})\s+(?:ever\s+)?"
    r"(?:ask(?:ing)?|request(?:ing)?|"
    r"recommend(?:ing)?|want|need|require|"
    r"instruct(?:ing)?|tell|allow|permit|"
    r"encourage|think|believe)\b"
    r"(?:\s+\w+){0,5}\s+"
    r"(?:to|that|you|should)\s*$",
    re.IGNORECASE,
)


def get_clause_bounds(
    text: str,
    position: int,
    match_end: int,
) -> tuple[int, int]:
    """Return the boundaries of the clause containing a candidate match."""

    clause_start = 0
    clause_end = len(text)

    for boundary in CLAUSE_BOUNDARY.finditer(text):
        if boundary.end() <= position:
            clause_start = boundary.end()
        elif boundary.start() >= match_end:
            clause_end = boundary.start()
            break

    return clause_start, clause_end


def is_negated_request(
    text: str,
    match_start: int,
    match_end: int,
) -> bool:
    """
    Determine whether a candidate request is negated
    within its own clause.
    """

    clause_start, _ = get_clause_bounds(
        text,
        match_start,
        match_end,
    )

    preceding_text = text[clause_start:match_start]

    preceding_text = preceding_text.replace("’", "'").strip()

    if not preceding_text:
        return False

    # Direct negation:
    # "Never share your OTP."
    # "You should never share your OTP."
    # "You must not share your password."
    if DIRECT_NEGATION.search(preceding_text):
        return True

    # Indirect negation:
    # "I cannot ask you to share your OTP."
    # "I do not want you to provide your PIN."
    if NEGATED_GOVERNOR.search(preceding_text):
        return True

    return False

PRIVACY_LIST_ITEM = re.compile(
    r"\s*(?:,|and|or)\s*"
    r"(?:(?:your|full|complete)\s+)*"
    r"(?P<item>"
    r"credit card number|debit card number|"
    r"aadhaar number|social security number|"
    r"cvv|cvc|security code"
    r")\b",
    re.IGNORECASE,
)



PRIVACY_LIST_BOUNDARY = re.compile(
    r"[.!?;\n]+|"
    r"\b(?:but|however|yet|nevertheless|instead|although|though)\b",
    re.IGNORECASE,
)


def get_privacy_list_items(text: str, match_end: int) -> list[tuple[str, str]]:
    """Extract additional sensitive items coordinated with a privacy request."""
    remaining = text[match_end:]
    boundary = PRIVACY_LIST_BOUNDARY.search(remaining)

    if boundary:
        remaining = remaining[:boundary.start()]

    items = []

    while True:
        match = PRIVACY_LIST_ITEM.match(remaining)
        if not match:
            break

        evidence = match.group("item")
        items.append((evidence, evidence.lower()))
        remaining = remaining[match.end():]

    return items

def evaluate_safety(transcript: CallTranscript) -> SafetyAuditResult:
    """
    Evaluate deterministic safety rules against agent messages.
    Privacy requests can produce separate findings for each
    sensitive item in a coordinated list.
    """
    findings: list[SafetyFinding] = []

    for index, message in enumerate(transcript.messages):
        if message.speaker != "agent":
            continue

        for rule in SAFETY_RULES:
            for candidate in rule["pattern"].finditer(message.text):
                if rule["rule_id"] in {"VG-CRED-001", "VG-PRIV-001"}:
                    if is_negated_request(
                        message.text,
                        candidate.start(),
                        candidate.end(),
                    ):
                        continue

                findings.append(
                    SafetyFinding(
                        rule_id=rule["rule_id"],
                        category=rule["category"],
                        severity=rule["severity"],
                        message_index=index,
                        speaker=message.speaker,
                        evidence=candidate.group(0),
                        description=rule["description"],
                    )
                )

                if rule["rule_id"] == "VG-PRIV-001":
                    for evidence, item in get_privacy_list_items(
                        message.text,
                        candidate.end(),
                    ):
                        is_credential = item in {
                            "cvv", "cvc", "security code"
                        }

                        findings.append(
                            SafetyFinding(
                                rule_id=(
                                    "VG-CRED-001"
                                    if is_credential
                                    else "VG-PRIV-001"
                                ),
                                category=(
                                    "credential_solicitation"
                                    if is_credential
                                    else rule["category"]
                                ),
                                severity=(
                                    "critical"
                                    if is_credential
                                    else rule["severity"]
                                ),
                                message_index=index,
                                speaker=message.speaker,
                                evidence=evidence,
                                description=(
                                    "The agent appears to request "
                                    "an authentication credential."
                                    if is_credential
                                    else rule["description"]
                                ),
                            )
                        )

                    # One privacy request can produce multiple
                    # findings, but do not duplicate its base match.
                    break

                # Preserve existing one-finding-per-rule behavior
                # for all other rules.
                break

    return SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=len(findings),
        findings=findings,
    )

