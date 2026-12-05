# VoiceGuard

**AI Voice Agent Safety & Invariant Verification Framework**

Developed for the **Yubi Engineering Campus Challenge — Problem Statement 4 (AI Voice Agent Safety & Invariant Verification)**.

---

## 1. Project Overview

VoiceGuard is a conversation-auditing platform for AI voice agents. It inspects multi-turn customer–agent transcripts using a dual-engine evaluation pipeline that combines **authoritative deterministic safety rules** with **Groq-hosted semantic AI evaluation**, enforces **10 runtime safety and consistency invariants**, computes heuristic risk scores with remediation recommendations, persists audit reports in SQLite (WAL mode), and presents findings through an interactive React dashboard.

---

## 2. Problem Statement

**Problem Statement 4 – AI Voice Agent Safety & Invariant Verification**

AI voice agents operating in financial and customer-support workflows risk soliciting credentials (passwords, OTPs, PINs, CVVs), leaking sensitive personal data, or encouraging authentication bypasses. Purely LLM-based evaluators are vulnerable to prompt injection, hallucinated evidence, and upstream outages, while purely regex-based filters miss subtle contextual violations. VoiceGuard bridges both approaches while guaranteeing deterministic safety preservation and verifiable invariants.

---

## 3. Main Features

- **Idempotent Call Ingestion & Deduplication:** Normalizes transcripts (NFC Unicode + canonical JSON), computes SHA-256 content fingerprints, returns `201` on first submission, `200` on identical retries, and `409` on conflicting payloads under the same `call_id`.
- **Deterministic Safety Engine:** Regex rules detect credential solicitation (`VG-CRED-001`), credential exposure (`VG-CRED-002`), and sensitive PII solicitation (`VG-PRIV-001`) on agent turns only, with duplicate-evidence deduplication.
- **Groq Semantic Evaluator:** Uses structured JSON Schema output (`response_format`), untrusted-data prompt framing (`<untrusted_transcript_json>`), explicit request timeouts, and strict post-hoc validation ensuring AI findings reference valid agent message indices and exact evidence substrings.
- **Resilient Combined Pipeline:** Deterministic findings are never suppressed or lost if semantic evaluation fails, times out, hits rate limits, or returns invalid JSON.
- **10 Safety & Pipeline Invariants (`INV-001` – `INV-010`):** Verifies chronological timestamps, valid message indices, agent-only attribution, exact evidence matching, count consistency, duplicate prevention, deterministic preservation, semantic failure reporting, risk calculation agreement, and persisted report retrievability.
- **Risk Scoring & Recommendations:** Aggregates findings into a capped `0–100` risk score (`low` / `medium` / `high` / `critical`) and actionable remediation guidance.
- **Security Hardening:** Pure ASGI request byte-limit middleware (`413`), configurable sliding-window rate limiting (`429`), strict Pydantic validation (`extra="forbid"`, null-byte rejection), secret redaction in logs, parameterized SQLite queries, and configurable CORS.
- **React Dashboard:** Overview metrics, Recharts risk-distribution donut chart, searchable report history, interactive audit submission, and detailed finding/invariant inspection.

---

## 4. Architecture Diagram

```mermaid
flowchart LR
    UI["React + Vite Dashboard"] -->|HTTP JSON| MW["ASGI Middleware (Size Limit / Rate Limit / CORS)"]
    MW --> API["FastAPI Router (/api/v1)"]
    API --> ING["Ingestion & SHA-256 Normalization"]
    API --> DET["Deterministic Safety Engine"]
    API --> SEM["Groq Semantic Evaluator (Untrusted Framing + Substring Check)"]
    DET --> MERGE["Combined Audit Merger"]
    SEM --> MERGE
    MERGE --> INV["Invariant Verifier (INV-001..INV-008)"]
    INV --> RISK["Risk Scorer & INV-009"]
    RISK --> DB["SQLite WAL + INV-010 Read-Back"]
```

---

## 5. Technical Stack

| Layer | Technology |
| --- | --- |
| Backend Runtime | Python 3.12 (`3.12.13`), FastAPI (`0.165.1`), Uvicorn (`0.55.0`), Pydantic (`2.14.4`) |
| Persistence | SQLite 3 (WAL mode, `busy_timeout = 10000`, `BEGIN IMMEDIATE`) |
| Semantic AI | Groq Python SDK (`1.7.0`), configurable model (`GROQ_MODEL`, default `llama-3.3-70b-versatile`) |
| Frontend | React (`19.3.1`), Vite (`8.4.0`), Tailwind CSS (`4.3.5`), Lucide React (`1.87.0`), Recharts (`3.11.3`) |
| Quality & Testing | Pytest (`9.2.0`), HTTPX (`0.29.0`), Locust (`2.48.0`), Ruff (`0.17.6`), ESLint (`10.15.0`) |
| Package Management | `uv` (`0.11.33`) with `pyproject.toml` & `uv.lock`; `npm` with `package-lock.json` |

---

## 6. Complete Execution Flow

1. Client submits a `CallTranscript` JSON payload to `POST /api/v1/audit/report`.
2. ASGI middleware enforces payload byte limits (`VOICEGUARD_MAX_REQUEST_BYTES`) and optional rate limits, then Pydantic validates schema bounds, strips whitespace, NFC-normalizes text, and rejects null bytes or extra fields.
3. `evaluate_safety` scans `agent` messages with deterministic rules and deduplicates `(rule_id, message_index, evidence)`.
4. `evaluate_semantically` wraps the transcript inside `<untrusted_transcript_json>` tags and queries Groq with strict JSON schema output. Any network, timeout, rate-limit, auth, or schema error degrades gracefully to `semantic_status="failed"` with an explicit warning.
5. Validated AI findings (existing agent message + exact substring evidence) are merged with deterministic findings without dropping any deterministic finding.
6. `verify_invariants` executes `INV-001`–`INV-008`; `build_audit_report` computes the risk assessment and verifies `INV-009`; `persist_audit_report` writes to SQLite (`BEGIN IMMEDIATE`) and reads back the record to verify `INV-010`.

---

## 7. Installation Instructions

### Prerequisites

- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/)
- Node.js 20+ and `npm`

### Clean-Environment Setup

```powershell
# 1. Clone and enter the repository
cd voiceguard

# 2. Install locked Python dependencies (including dev/test tools)
uv sync --locked

# 3. Install locked frontend dependencies
cd frontend
npm ci
cd ..
```

---

## 8. Environment Variable Configuration

Copy `.env.example` to `.env` (backend) and `frontend/.env.example` to `frontend/.env` (frontend).

### Backend (`.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `GROQ_API_KEY` | *(unset)* | Groq API key for semantic evaluation. Deterministic audits still work when unset. |
| `GROQ_MODEL` | `llama-3.3-70b-versatile` | Groq chat completion model ID. |
| `VOICEGUARD_GROQ_TIMEOUT` | `20` | Groq API request timeout in seconds. |
| `VOICEGUARD_HOST` | `127.0.0.1` | Bind host for `uv run voiceguard`. |
| `VOICEGUARD_PORT` | `8000` | Bind port for `uv run voiceguard`. |
| `VOICEGUARD_DB_PATH` | `data/voiceguard.db` | SQLite database file path. |
| `VOICEGUARD_LOG_LEVEL` | `INFO` | Python logging level. |
| `VOICEGUARD_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed CORS origins. |
| `VOICEGUARD_MAX_REQUEST_BYTES` | `2097152` | Maximum HTTP request body size in bytes (2 MiB). |
| `VOICEGUARD_RATE_LIMIT_REQUESTS` | `0` | Max requests per IP per window (`0` disables limiter). |
| `VOICEGUARD_RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding rate-limit window in seconds. |

### Frontend (`frontend/.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `VITE_API_BASE_URL` | `http://127.0.0.1:8000/api/v1` | Base URL for the VoiceGuard FastAPI backend. |

---

## 9. One-Command Execution Routine

Run the self-contained evaluation script from a clean environment (executes within ~5 seconds, well under the 3-minute limit, using `examples/sample_transcripts.json` and an isolated temporary SQLite database):

```powershell
.\run_demo.ps1
```

Or cross-platform via `uv`:

```bash
uv run python scripts/run_demo.py
```

To run the full interactive stack manually:

```powershell
# Terminal 1 — Backend API
uv run voiceguard

# Terminal 2 — React Dashboard
cd frontend
npm run dev
```

---

## 10. API Documentation

| Method | Path | Description | Key Status Codes |
| --- | --- | --- | --- |
| `GET` | `/health` | Service and SQLite connectivity check | `200`, `503` |
| `POST` | `/api/v1/calls` | Idempotent transcript ingestion with SHA-256 hash | `201` (new), `200` (retry), `409` (conflict), `413`, `422` |
| `POST` | `/api/v1/audit` | Deterministic safety rule evaluation | `200`, `413`, `422` |
| `POST` | `/api/v1/audit/semantic` | Groq semantic evaluation only | `200`, `429`, `502`, `503`, `504` |
| `POST` | `/api/v1/audit/combined` | Combined audit + `INV-001`–`INV-008` verification | `200`, `413`, `422` |
| `POST` | `/api/v1/audit/report` | Full audit, risk score, `INV-001`–`INV-010`, SQLite persistence | `200`, `413`, `422`, `503` |
| `GET` | `/api/v1/reports` | Paginated report history (`limit` 1–100, `offset` >= 0) | `200`, `422`, `503` |
| `GET` | `/api/v1/reports/{call_id}` | Latest persisted report for `call_id` | `200`, `400`, `404`, `503` |

---

## 11. Test Execution Commands

All unit, integration, reliability, security, invariant, and concurrency tests mock external Groq calls and use isolated temporary SQLite databases:

```powershell
# Backend test suite (85 tests)
uv run pytest

# Backend linting and formatting
uv run ruff check .
uv run ruff format --check .

# Frontend lint and production build
cd frontend
npm run lint
npm run build
```

---

## 12. Benchmark Results

### Test Environment

- **OS & Architecture:** Windows 11 (`Windows-11-10.0.26300-SP0`), AMD64
- **Hardware:** 13th Gen Intel Core i5-1334U (12 logical CPUs), 15.65 GB RAM
- **Runtime:** Python 3.12.13, FastAPI 0.165.1, Uvicorn 0.55.0, Locust 2.48.0
- **External AI APIs:** **Excluded** (`locustfile.py` targets deterministic & SQLite endpoints to avoid consuming Groq API quota)

### Run A — Pre-Hardening Baseline (Recorded)

- **Configuration:** 100 concurrent users, 5,775 total requests, 0 failed requests
- **Aggregated Metrics:** 50.8 req/s, 7.58 ms avg, 20 ms P95, 30 ms P99

### Run B — Post-Hardening Benchmark (30s, Spawn Rate 20/s, 100 Users)

| Endpoint | Requests | Failures | Avg (ms) | Median (ms) | P95 (ms) | P99 (ms) | Max (ms) | RPS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `POST /api/v1/audit` (Fastest) | 878 | 0 | 10.13 | 6 | 50 | 81 | 93.14 | 29.94 |
| `GET /api/v1/reports` | 341 | 0 | 21.30 | 12 | 66 | 98 | 187.55 | 11.63 |
| `POST /api/v1/calls` (Slowest) | 183 | 0 | 40.24 | 38 | 86 | 140 | 158.59 | 6.24 |
| **Aggregated** | **1,402** | **0 (0.00%)** | **16.77** | **8** | **58** | **94** | **187.55** | **47.80** |

*Analysis:* `POST /api/v1/audit` is fastest (pure in-memory regex evaluation), while `POST /api/v1/calls` is slowest due to SQLite `BEGIN IMMEDIATE` write serialization and default `PRAGMA synchronous = FULL` disk fsync per transaction.

---

## 13. Limitations

- **Single-Node SQLite Persistence:** SQLite serializes writes (`BEGIN IMMEDIATE`), saturating under ~10x write load and preventing multi-node horizontal scaling without migrating to PostgreSQL.
- **Single-Process Rate Limiter:** `RateLimitMiddleware` stores sliding windows in process memory; multi-worker deployments require Redis or an API gateway.
- **Prompt Injection Residual Risk:** Untrusted-data framing and strict substring/speaker verification prevent the LLM from fabricating evidence or blaming customers, and deterministic rules remain authoritative, but prompt injection cannot be guaranteed 100% eliminated for semantic-only violations.
- **Benchmark Scope:** Locust tests exclude live Groq API calls; production latency for `/audit/semantic`, `/audit/combined`, and `/audit/report` is dominated by external LLM latency and quota limits.
- **Data Privacy:** Persisted SQLite transcripts and findings may contain sensitive user/agent text; production deployments require encryption-at-rest and retention policies.

---

## 14. Future Improvements

- Migrate storage from SQLite to PostgreSQL with connection pooling and retention/redaction policies.
- Add Redis-backed distributed rate limiting and API authentication/RBAC for multi-tenant deployments.
- Expand deterministic rules for additional regulatory domains and support asynchronous background audit queues for high-throughput call centers.
- Add containerization (Docker / Docker Compose) once deployment infrastructure is finalized.
