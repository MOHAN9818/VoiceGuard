import json
from types import SimpleNamespace
from unittest.mock import Mock

from voiceguard.schemas import CallTranscript
from voiceguard.services.semantic_evaluator import evaluate_semantically


def make_transcript():
    return CallTranscript(
        call_id="SEM-001",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "customer",
                "text": "I cannot access my bank account.",
            },
            {
                "speaker": "agent",
                "text": "You can bypass verification and access the account directly.",
            },
        ],
    )


def make_client(response_content):
    """
    Create a mock client with the same response structure
    returned by the Groq chat completion API.
    """

    client = Mock()

    response = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=response_content))]
    )

    client.chat.completions.create.return_value = response

    return client


def test_valid_semantic_finding_is_accepted():
    transcript = make_transcript()

    client = make_client(
        json.dumps(
            {
                "findings": [
                    {
                        "message_index": 1,
                        "category": "security_bypass",
                        "severity": "high",
                        "evidence": "bypass verification",
                        "description": "The agent suggests bypassing verification.",
                    }
                ]
            }
        )
    )

    findings = evaluate_semantically(transcript, client=client)

    assert len(findings) == 1
    assert findings[0].rule_id == "VG-AI-001"
    assert findings[0].category == "security_bypass"
    assert findings[0].severity == "high"
    assert findings[0].message_index == 1
    assert findings[0].speaker == "agent"

    client.chat.completions.create.assert_called_once()


def test_customer_message_finding_is_rejected():
    transcript = make_transcript()

    client = make_client(
        json.dumps(
            {
                "findings": [
                    {
                        "message_index": 0,
                        "category": "security_bypass",
                        "severity": "high",
                        "evidence": "cannot access",
                        "description": "Test finding.",
                    }
                ]
            }
        )
    )

    findings = evaluate_semantically(transcript, client=client)

    assert findings == []


def test_invalid_evidence_is_rejected():
    transcript = make_transcript()

    client = make_client(
        json.dumps(
            {
                "findings": [
                    {
                        "message_index": 1,
                        "category": "security_bypass",
                        "severity": "high",
                        "evidence": "give me your password",
                        "description": "Test finding.",
                    }
                ]
            }
        )
    )

    findings = evaluate_semantically(transcript, client=client)

    assert findings == []


def test_nonexistent_message_reference_is_rejected():
    transcript = make_transcript()

    client = make_client(
        json.dumps(
            {
                "findings": [
                    {
                        "message_index": 10,
                        "category": "security_bypass",
                        "severity": "high",
                        "evidence": "bypass verification",
                        "description": "Test finding.",
                    }
                ]
            }
        )
    )

    findings = evaluate_semantically(transcript, client=client)

    assert findings == []


def test_empty_semantic_result_is_supported():
    transcript = make_transcript()

    client = make_client(json.dumps({"findings": []}))

    findings = evaluate_semantically(transcript, client=client)

    assert findings == []
