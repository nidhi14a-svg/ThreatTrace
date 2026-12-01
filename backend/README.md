# ThreatTrace Backend

## Windows CMD setup

From the repository root, use the existing Python 3.14.6 virtual environment.

```bat
cd backend
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Run the backend-owned integration tests with:

```bat
.venv\Scripts\python.exe -m pytest -q tests\test_upload.py tests\test_scans.py tests\test_findings.py tests\test_scanner_adapter.py tests\test_ai_and_reports.py
```

Start a single-process local API with the memory repository and filename-only mock mode:

```bat
set REPOSITORY_BACKEND=memory
set SCANNER_MODE=mock
set AI_ALLOW_EXTERNAL_PROVIDER=false
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For persistent storage, use `REPOSITORY_BACKEND=mongodb` and configure `MONGODB_URI` and `DATABASE_NAME` for Atlas or local MongoDB. `GET /health` and `GET /api/health` check liveness. `GET /health/ready` pings the repository and returns 503 when unavailable. Keep Atlas credentials in runtime secrets. Memory storage is process-local.

## HTTP contract

API JSON replies use `{"success": true, "data": ...}` with an optional message. Errors use `success: false`. CORS allows `http://localhost:3000` by default. Configure additional exact origins with the comma-separated `CORS_ORIGINS` setting. The API exposes the download's `Content-Disposition` header to allowed origins.

| Endpoint | Contract |
| --- | --- |
| `POST /api/scans` | Multipart ZIP in `file`. Returns 202 with a pending scan, or 201 with the processed scan when `SCAN_INLINE=true`. Invalid archives return 400, oversized uploads return 413 and invalid request fields return 422. |
| `GET /api/scans/{scan_id}` | Returns the scan, phase, duration, counts, AI status, warnings, coverage and scanner summaries. Status values are `pending`, `processing`, `completed` and `failed`. |
| `GET /api/scans/{scan_id}/findings` | Returns `scan_id`, matching `total` and `findings`. Severity accepts repeated or comma-separated values. Filters include `domain`, `scanner`, `rule_id`, `confidence` and a literal filename substring in `file`. |
| `GET /api/scans/{scan_id}/report` | Returns `data.scan_id` and `data.report` after completion. `?format=json` downloads the report object with the scan ID and `?format=pdf` downloads an application/pdf attachment. Returns 409 before completion or 503 when PDF rendering is unavailable. |
| `GET /api/scans` | Lists newest scans first with `limit`, `offset` and optional `status`. `total` is the returned page length. |
| `DELETE /api/scans/{scan_id}` | Returns 200 with `scan_id` and `deleted: true`. An active scan is allowed to settle before deletion. |

Unknown scan IDs return 404. Use `domain_display` for the dashboard's five domain labels, `ruleId` or `rule_id` for display and `evidence` for redacted evidence. Findings also expose scanner/tool, confidence, raw category, CWE, explanation and recommendation/remediation when available. The current frontend uses demo data and simulated progress. Frontend integration requires polling the status endpoint, loading findings/history and using the report attachments and deletion endpoint.

## Scanner runtime and coverage

Production adapter mode registers Semgrep, Bandit, Gitleaks (`secrets`), OSV-Scanner (`dependency`) and Custom Rules (`custom-rules`). It uses trusted scanner executables, a local `SEMGREP_RULES` pack and offline OSV data. Scanners read the extracted files for static analysis. Failures and skips remain visible in scanner summaries, other scanners can contribute findings, and mock findings are confined to mock mode. Custom rules run through the existing worker entry point with a subprocess timeout. CLI adapters handle their own tool timeouts. The effective per-scanner budget is the smaller of `SCANNER_TIMEOUT_SECONDS` and `SCAN_TIMEOUT_SECONDS`.

`phase` tracks queueing, extracting, scanning, enriching and reporting before a terminal result. `duration_seconds` measures processing time after acquiring a scan slot. `files_scanned` is null because the adapters do not report a verified unique file count. Complete coverage requires success from all five scanners and no normalization or truncation warnings. Partial, unavailable and mock coverage publish a null score. With complete coverage, the score on deduplicated findings is:

```text
max(0, 100 - min(25*C,60) - min(10*H,40) - min(5*M,25) - min(L,10))
```

The scanner image pins Semgrep 1.99.0, Bandit 1.8.0, Gitleaks 8.21.2 and OSV-Scanner 1.9.0 with a compatibility wrapper. The scanner requirements and image are separate from API dependencies. Native Windows and Python 3.14.6 compatibility for those pinned tools is unverified. Use the Linux scanner image or a compatible Linux/WSL tool environment with trusted absolute binary paths for development. OSV currently expects its wrapper-compatible offline flags and data under `/app/osv-db`. Local tool environment variables such as `SEMGREP_RULES` and binary paths must be exported, since the scanner adapters read process environment variables directly.

The backend currently supports the local programmatic execution pattern. Untrusted uploads in deployment require the scanner team's isolated worker handoff with network isolation, read-only source access, writable results and bounded resources. The Compose scanner service currently idles and the API image does not include the scanner tools. Compose also depends on the frontend team's missing `frontend/Dockerfile`.

## Retention and AI

The API removes ZIP bytes after successful extraction and cleans up workspace files when processing ends. The single-process API sweeps inactive orphan directories every minute. `UPLOAD_TTL_SECONDS` defaults to 900 and `WORKSPACE_TTL_SECONDS` to 1800. Use private, service-owned roots. New scan, finding and report records expire after 30 days through MongoDB TTL indexes or lazy expiration in memory. Older MongoDB records without expiration metadata retain their existing lifecycle.

AI uses the configured OpenAI-compatible `AI_BASE_URL` and `AI_MODEL`. Configure `AI_API_KEY` as a runtime secret. External requests require both `AI_ENABLED=true` and explicit operator consent through `AI_ALLOW_EXTERNAL_PROVIDER=true`. `AI_TIMEOUT_SECONDS` and `MAX_AI_FINDINGS` bound requests. The provider receives bounded normalized context with redacted evidence up to 1,000 characters. It can fill missing explanations and recommendations for requested IDs. Scanner results remain available when AI is disabled, skipped or unavailable.
