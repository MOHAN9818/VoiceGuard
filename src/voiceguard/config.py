import logging
import os
import re

from dotenv import load_dotenv

load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
DEFAULT_MAX_REQUEST_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_GROQ_TIMEOUT_SECONDS = 20.0

_GROQ_KEY_PATTERN = re.compile(r"gsk_[A-Za-z0-9]{10,}")


class SecretRedactionFilter(logging.Filter):
    """Redact API keys and known secret patterns from log output."""

    def filter(self, record: logging.LogRecord) -> bool:
        api_key = os.getenv("GROQ_API_KEY") or ""
        message = record.getMessage()

        if api_key and api_key in message:
            message = message.replace(api_key, "[REDACTED]")

        message = _GROQ_KEY_PATTERN.sub("[REDACTED_GROQ_KEY]", message)
        record.msg = message
        record.args = ()
        return True


def configure_logging() -> None:
    level_name = os.getenv("VOICEGUARD_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)

    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
    else:
        root_logger.setLevel(level)

    redaction_filter = SecretRedactionFilter()
    for handler in root_logger.handlers:
        if not any(isinstance(f, SecretRedactionFilter) for f in handler.filters):
            handler.addFilter(redaction_filter)


def get_groq_api_key() -> str | None:
    value = os.getenv("GROQ_API_KEY")
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def get_groq_model() -> str:
    value = os.getenv("GROQ_MODEL")
    if value is not None and value.strip():
        return value.strip()
    return "llama-3.3-70b-versatile"


def get_groq_timeout() -> float:
    raw = os.getenv("VOICEGUARD_GROQ_TIMEOUT", "")
    if not raw:
        return DEFAULT_GROQ_TIMEOUT_SECONDS
    try:
        parsed = float(raw)
        return parsed if parsed > 0 else DEFAULT_GROQ_TIMEOUT_SECONDS
    except ValueError:
        return DEFAULT_GROQ_TIMEOUT_SECONDS


def get_cors_origins() -> list[str]:
    raw = os.getenv("VOICEGUARD_CORS_ORIGINS", "")
    if not raw.strip():
        return list(DEFAULT_CORS_ORIGINS)
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def get_max_request_bytes() -> int:
    raw = os.getenv("VOICEGUARD_MAX_REQUEST_BYTES", "")
    if not raw:
        return DEFAULT_MAX_REQUEST_BYTES
    try:
        parsed = int(raw)
        return parsed if parsed > 0 else DEFAULT_MAX_REQUEST_BYTES
    except ValueError:
        return DEFAULT_MAX_REQUEST_BYTES


def get_rate_limit_config() -> tuple[int, int]:
    """Return (max_requests, window_seconds); 0 disables rate limiting."""
    raw_limit = os.getenv("VOICEGUARD_RATE_LIMIT_REQUESTS", "0")
    raw_window = os.getenv("VOICEGUARD_RATE_LIMIT_WINDOW_SECONDS", "60")
    try:
        limit = max(0, int(raw_limit))
    except ValueError:
        limit = 0
    try:
        window = max(1, int(raw_window))
    except ValueError:
        window = 60
    return limit, window


def get_server_host() -> str:
    return os.getenv("VOICEGUARD_HOST", "127.0.0.1")


def get_server_port() -> int:
    raw = os.getenv("VOICEGUARD_PORT", "8000")
    try:
        port = int(raw)
        return port if 1 <= port <= 65535 else 8000
    except ValueError:
        return 8000
