import uuid
from typing import ClassVar

from locust import HttpUser, between, task


class VoiceGuardUser(HttpUser):
    wait_time = between(1, 3)

    transcript: ClassVar[dict] = {
        "call_id": "BENCHMARK-AUDIT",
        "agent_id": "BENCHMARK-AGENT",
        "messages": [
            {
                "speaker": "customer",
                "text": "I need help with my bank account.",
            },
            {
                "speaker": "agent",
                "text": "I can help you check your account balance.",
            },
            {
                "speaker": "customer",
                "text": "Thank you for your assistance.",
            },
        ],
    }

    @task(5)
    def deterministic_audit(self):
        with self.client.post(
            "/api/v1/audit",
            json=self.transcript,
            name="/api/v1/audit",
            catch_response=True,
        ) as response:
            if response.status_code != 200:
                response.failure(f"Audit failed: HTTP {response.status_code}")
                return

            try:
                response.json()
            except ValueError:
                response.failure("Audit returned invalid JSON")
                return

            response.success()

    @task(2)
    def retrieve_report_history(self):
        with self.client.get(
            "/api/v1/reports?limit=20&offset=0",
            name="/api/v1/reports",
            catch_response=True,
        ) as response:
            if response.status_code != 200:
                response.failure(f"Report history failed: HTTP {response.status_code}")
                return

            response.success()

    @task(1)
    def ingest_call(self):
        payload = {
            **self.transcript,
            "call_id": f"LOAD-{uuid.uuid4().hex}",
        }

        with self.client.post(
            "/api/v1/calls",
            json=payload,
            name="/api/v1/calls",
            catch_response=True,
        ) as response:
            if response.status_code != 201:
                response.failure(f"Ingestion failed: HTTP {response.status_code}")
                return

            response.success()
