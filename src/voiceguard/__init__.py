import uvicorn

from voiceguard.config import get_server_host, get_server_port


def main() -> None:
    uvicorn.run(
        "voiceguard.main:app",
        host=get_server_host(),
        port=get_server_port(),
    )
