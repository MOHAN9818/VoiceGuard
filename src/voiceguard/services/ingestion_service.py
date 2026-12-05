from voiceguard.core.normalization import calculate_content_hash, normalize_transcript
from voiceguard.schemas import CallTranscript
from voiceguard.storage.database import save_call


def ingest_conversation(transcript: CallTranscript) -> dict:
    """
    Coordinates transcript normalization,
    fingerprint generation and persistence.
    """

    normalized_data = normalize_transcript(transcript)

    content_hash = calculate_content_hash(normalized_data)

    result = save_call(normalized_data, content_hash)

    return result
