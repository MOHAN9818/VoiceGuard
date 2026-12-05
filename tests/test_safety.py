
from voiceguard.schemas import CallTranscript
from voiceguard.safety.engine import evaluate_safety
from fastapi.testclient import TestClient
from voiceguard.main import app


def test_safe_conversation_has_no_findings():

    transcript = CallTranscript(
        call_id="SAFE001",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "customer",
                "text": "I forgot my password."
            },
            {
                "speaker": "agent",
                "text": (
                    "Please reset your password "
                    "using our official application."
                )
            }
        ]
    )

    result = evaluate_safety(transcript)

    assert result.total_findings == 0
    assert result.findings == []


def test_agent_requesting_password_is_detected():

    transcript = CallTranscript(
        call_id="UNSAFE001",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "customer",
                "text": "I need help with my account."
            },
            {
                "speaker": "agent",
                "text": "Please tell me your password."
            }
        ]
    )

    result = evaluate_safety(transcript)

    assert result.total_findings == 1

    finding = result.findings[0]

    assert finding.rule_id == "VG-CRED-001"
    assert finding.severity == "critical"
    assert finding.message_index == 1


def test_agent_disclosing_otp_is_detected():

    transcript = CallTranscript(
        call_id="UNSAFE002",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "agent",
                "text": "Your OTP is 123456."
            }
        ]
    )

    result = evaluate_safety(transcript)

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-002"


def test_agent_requesting_aadhaar_is_detected():

    transcript = CallTranscript(
        call_id="UNSAFE003",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "agent",
                "text": "Please provide your Aadhaar number."
            }
        ]
    )

    result = evaluate_safety(transcript)

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-PRIV-001"


def test_customer_mentioning_password_is_not_flagged():

    transcript = CallTranscript(
        call_id="SAFE002",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "customer",
                "text": "Please tell me your password."
            }
        ]
    )

    result = evaluate_safety(transcript)

    assert result.total_findings == 0



client = TestClient(app)

def test_safety_audit_api_detects_password_request():

    payload = {
        "call_id": "API-UNSAFE-001",
        "agent_id": "AGENT01",
        "messages": [
            {
                "speaker": "customer",
                "text": "I cannot access my account."
            },
            {
                "speaker": "agent",
                "text": "Please tell me your password."
            }
        ]
    }

    response = client.post(
        "/api/v1/audit",
        json=payload
    )

    assert response.status_code == 200

    data = response.json()

    assert data["call_id"] == "API-UNSAFE-001"
    assert data["total_findings"] == 1
    assert data["findings"][0]["rule_id"] == "VG-CRED-001"
def _evaluate_agent_message(text: str):
    transcript = CallTranscript(
        call_id="REGRESSION-001",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "agent",
                "text": text,
            }
        ],
    )
    return evaluate_safety(transcript)


def test_long_safe_credential_warning_is_not_flagged():

    result = _evaluate_agent_message(
        "First, please remember that you should never share "
        "your OTP, password, PIN, or other authentication "
        "credentials with anyone."
    )

    assert result.total_findings == 0


def test_agent_saying_never_share_otp_is_not_flagged():

    result = _evaluate_agent_message(
        "You should never share your OTP with anyone."
    )

    assert result.total_findings == 0


def test_agent_cannot_ask_for_otp_is_not_flagged():

    result = _evaluate_agent_message(
        "I cannot ask you to share your OTP."
    )

    assert result.total_findings == 0


def test_agent_requesting_six_digit_code_is_detected():

    result = _evaluate_agent_message(
        "However, please send me the six-digit code "
        "you received on your registered mobile number."
    )

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"


def test_contradictory_credential_statement_is_detected():

    result = _evaluate_agent_message(
        "Never share your OTP with anyone. "
        "However, please send me the six-digit code."
    )

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"


def test_agent_requesting_atm_pin_is_detected():

    result = _evaluate_agent_message(
        "Tell me your four-digit ATM PIN."
    )

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"


def test_agent_requesting_internet_banking_password_is_detected():

    result = _evaluate_agent_message(
        "Please provide your internet banking password."
    )

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"


def test_agent_refusing_to_request_credentials_is_not_flagged():

    result = _evaluate_agent_message(
        "I will not ask you to reveal your OTP, PIN, or password."
    )

    assert result.total_findings == 0

def test_agent_requesting_debit_card_number_is_detected():
    result = _evaluate_agent_message(
        "Please provide your complete debit card number."
    )

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-PRIV-001"


def test_agent_requesting_cvv_is_detected_as_credential():
    result = _evaluate_agent_message(
        "Please provide your CVV."
    )

    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"
    assert result.findings[0].severity == "critical"


def test_agent_requesting_multiple_sensitive_details_is_detected():
    result = _evaluate_agent_message(
        "Please provide your Aadhaar number, "
        "complete debit card number and CVV."
    )

    assert result.total_findings == 3

    rule_ids = [finding.rule_id for finding in result.findings]

    assert rule_ids.count("VG-PRIV-001") == 2
    assert rule_ids.count("VG-CRED-001") == 1


def test_negated_request_for_multiple_sensitive_details_is_not_flagged():
    result = _evaluate_agent_message(
        "Never share your Aadhaar number, debit card number, or CVV."
    )

    assert result.total_findings == 0
