# ThreatTrace Backend

FastAPI backend for ZIP upload validation, isolated extraction, scan orchestration, normalized findings, optional AI explanations, MongoDB/in-memory persistence, and report generation.

## Configuration

Copy `.env.example` to `.env` inside `backend/` (or configure environment variables).

Key settings:
- `REPOSITORY_BACKEND`: `mongodb` (default) or `memory` (useful for local runs without MongoDB)
- `SCANNER_MODE`: `production` (default, calls `app/scanners/` classes) or `mock` (filename-only stand-in)
- `SCAN_INLINE`: `false` (default, background execution returning `202`) or `true` (inline execution returning `201`)
- `AI_API_KEY`: optional OpenAI-compatible API key; scans complete cleanly with `ai_status="skipped_missing_key"` when unset
- ZIP bounds: 100 MB upload (`MAX_UPLOAD_SIZE=104857600`), 5,000 entries (`MAX_ARCHIVE_ENTRIES=5000`), 250 MB extracted (`MAX_EXTRACTED_SIZE=262144000`), 100:1 compression ratio (`MAX_COMPRESSION_RATIO=100.0`), 50 MB per entry (`MAX_ENTRY_SIZE=52428800`)

## Start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

## API Endpoints

- `GET /health` & `GET /api/health` — liveness status
- `GET /health/ready` — repository connectivity check
- `POST /api/scans` — multipart ZIP upload (`file`), starts scan
- `GET /api/scans` — list scans (`limit`, `offset`, `status`)
- `GET /api/scans/{scan_id}` — scan status, counts, warnings, and per-scanner execution summaries
- `DELETE /api/scans/{scan_id}` — delete scan, findings, report, and any remaining files
- `GET /api/scans/{scan_id}/findings` — normalized findings with filters (`severity`, `domain`, `scanner`, `rule_id`, `confidence`, `file`)
- `GET /api/scans/{scan_id}/report` — aggregated vulnerability report (returns `409` while scan is not `completed`)

## Test

```powershell
pytest -q
```
