import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SAMPLE_FILE = ROOT_DIR / "examples" / "sample_transcripts.json"


def _find_free_port(preferred: int = 8000) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if sock.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _request_json(
    base_url: str,
    method: str,
    path: str,
    payload: dict | None = None,
) -> tuple[int, dict | list]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {path} failed ({err.code}): {body}") from err


def main() -> int:
    if not SAMPLE_FILE.exists():
        print(f"Sample file not found: {SAMPLE_FILE}", file=sys.stderr)
        return 1

    transcripts = json.loads(SAMPLE_FILE.read_text(encoding="utf-8"))
    port = _find_free_port(int(os.getenv("VOICEGUARD_PORT", "8000")))
    base_url = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        db_path = os.path.join(tmp_dir, "demo_voiceguard.db")
        env = os.environ.copy()
        env["VOICEGUARD_DB_PATH"] = db_path
        env["VOICEGUARD_LOG_LEVEL"] = "WARNING"

        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "voiceguard.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=str(ROOT_DIR),
            env=env,
        )

        try:
            healthy = False
            for _ in range(40):
                try:
                    status_code, health = _request_json(base_url, "GET", "/health")
                    if status_code == 200 and health.get("status") == "healthy":
                        healthy = True
                        break
                except (OSError, RuntimeError, urllib.error.URLError):
                    time.sleep(0.25)

            if not healthy:
                print(
                    "VoiceGuard server did not become healthy in time.", file=sys.stderr
                )
                return 1

            print(f"VoiceGuard Demo Runner (server: {base_url}, db: {db_path})")
            print("-" * 72)

            for transcript in transcripts:
                call_id = transcript["call_id"]
                ingest_status, ingest_body = _request_json(
                    base_url, "POST", "/api/v1/calls", transcript
                )
                _, report_body = _request_json(
                    base_url, "POST", "/api/v1/audit/report", transcript
                )

                risk = report_body["risk_assessment"]
                inv = report_body["invariant_verification"]
                print(
                    f"[{call_id}] ingest={ingest_status}({ingest_body['status']}) | "
                    f"risk={risk['risk_score']}/100 ({risk['risk_level']}) | "
                    f"findings={risk['total_findings']} | "
                    f"invariants={'PASS' if inv['passed'] else 'FAIL'} "
                    f"({inv['total_checks']} checks) | "
                    f"semantic={report_body['semantic_status']}"
                )

            _, history = _request_json(
                base_url, "GET", "/api/v1/reports?limit=20&offset=0"
            )
            print("-" * 72)
            print(f"Persisted reports retrieved from SQLite history: {len(history)}")
            return 0
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    raise SystemExit(main())
