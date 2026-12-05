import hashlib
import json

from voiceguard.schemas import CallTranscript


def normalize_transcript(transcript: CallTranscript) -> dict:
    """
    Convert a validated transcript into a
    deterministic JSON-compatible structure.
    """

    return transcript.model_dump(mode="json")


def calculate_content_hash(normalized_data: dict) -> str:
    """
    Generate SHA-256 fingerprint for the transcript.
    """

    canonical_json = json.dumps(
        normalized_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )

    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
