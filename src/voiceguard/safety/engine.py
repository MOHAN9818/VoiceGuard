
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


def evaluate_safety(
    transcript: CallTranscript,
) -> SafetyAuditResult:
    """
    Evaluate deterministic safety rules against agent messages.

    Each rule produces at most one finding per message.
    A negated candidate does not prevent a separate unsafe
    candidate in the same message from being detected.
    """

    findings: list[SafetyFinding] = []

    for index, message in enumerate(transcript.messages):

        # Customer statements are not agent misconduct.
        if message.speaker != "agent":
            continue

        for rule in SAFETY_RULES:

            # Examine candidates until an actual violation is found.
            for candidate in rule["pattern"].finditer(message.text):

                # Apply clause-aware negation to solicitation rules.
                if rule["rule_id"] in {
                    "VG-CRED-001",
                    "VG-PRIV-001",
                }:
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

                # One finding per rule per message.
                break

    return SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=len(findings),
        findings=findings,
    )
