# Backend <-> Scanner Service Interfaces Specification — Dev C (Person 3) & Dev B (Person 2)

- **Document:** `docs/SERVICE_INTERFACES_DEV_C.md`
- **Project:** Thread Trace — Source-Code Vulnerability Detection Platform
- **Owner:** Dev C / Person 3 (Cybersecurity, Scanner Integration & DevOps)
- **Collaborator:** Dev B / Person 2 (Backend Developer)
- **Status:** Consolidated Interface Specification
- **Version:** 1.1.0

---

## 1. Executive Summary & Purpose

This document defines the formal architectural and interface contracts between the **scanner modules** (authored by Dev C / Person 3 under `backend/app/scanners/`) and the **backend scan orchestration, adapter, AI, and API services** (authored by Dev B / Person 2).

Adherence to this contract ensures:
1. **Loose Coupling:** The backend orchestrator treats all scanners uniformly via the `BaseScanner` abstraction and `app.services.scanner_adapter` without coupling to tool-specific CLI invocations.
2. **Defensive Error Handling:** Individual scanner crashes or timeouts do not disrupt other scanner executions or compromise API reliability.
3. **Strict AI Boundaries:** External AI integration receives only sanitized, redacted finding summaries (`AIFindingContext`), never raw repositories or credentials.
4. **Clean Ownership:** Clear division of responsibilities prevents merge conflicts, redundant code, or architectural divergence between Dev B (Person 2) and Dev C (Person 3).

---

## 2. BaseScanner & Scanner Contract

All scanner adapters live under `backend/app/scanners/` (owned by Person 3) and inherit from the common abstract base class `BaseScanner` located at `backend/app/scanners/base_scanner.py`:

```python
async def scan(self, workspace: str) -> ScannerExecutionResult | list[dict]
```

- **`workspace`:** Absolute path to an isolated, read-only-intended extracted source tree. Scanners must never execute uploaded source code.
- **Preferred return type:** `ScannerExecutionResult` (`app.scanners.base_scanner.ScannerExecutionResult` or `app.schemas.scan.ScannerExecutionResult`, or matching object/dict):
  - `scanner_name`: `str`
  - `status`: `"success" | "partial" | "failed" | "skipped"`
  - `findings`: `list[dict]`
  - `duration_seconds`: `float`
  - `error`: `str | None`
- **Temporary compatibility:** Returning `list[dict]` directly is accepted by `app.services.scanner_adapter.coerce_scanner_result` and coerced into `ScannerExecutionResult(status="success", ...)`.

### 2.1 Abstract Base Class & Result Models (`backend/app/scanners/base_scanner.py`)
```python
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field

ScannerStatusType = Literal["success", "partial", "failed", "skipped"]


class ScannerStatus(str, Enum):
    """Execution status for an individual security scanner."""
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class ScannerExecutionResult(BaseModel):
    """Structured result model returned by every scanner execution."""
    scanner_name: str = Field(..., min_length=1, description="Unique identifier of the scanner")
    status: Literal["success", "partial", "failed", "skipped"] = Field(..., description="Execution status")
    findings: list[dict[str, Any]] = Field(default_factory=list, description="Raw finding dictionaries")
    duration_seconds: float = Field(default=0.0, ge=0.0, description="Execution duration in seconds")
    error: str | None = Field(default=None, description="Safe error description if partial or failed")


class BaseScanner(ABC):
    """Abstract base class for all Thread Trace security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique identifier of the scanner (e.g., 'semgrep', 'bandit')."""
        raise NotImplementedError

    @property
    def scanner_name(self) -> str:
        """Alias for name property."""
        return self.name

    @abstractmethod
    async def scan(self, workspace: str) -> ScannerExecutionResult:
        """
        Execute security scan against an isolated workspace directory.

        Args:
            workspace: Absolute path to the isolated directory containing extracted source code.

        Returns:
            ScannerExecutionResult: Structured result containing raw findings, status, duration, and error.
        """
        raise NotImplementedError

    async def safe_scan(self, workspace: str) -> ScannerExecutionResult:
        """Fault-isolated wrapper guaranteeing zero uncaught exceptions."""
        ...

    def create_result(
        self,
        status: Literal["success", "partial", "failed", "skipped"],
        findings: list[dict[str, Any]] | None = None,
        duration_seconds: float = 0.0,
        error: str | None = None,
    ) -> ScannerExecutionResult:
        """Helper method to construct a ScannerExecutionResult identified by this scanner."""
        return ScannerExecutionResult(
            scanner_name=self.name,
            status=status,
            findings=findings or [],
            duration_seconds=duration_seconds,
            error=error,
        )
```

---

## 3. Scanner Input Requirements

### 3.1 Input Parameters
- **`workspace` (`str`):**
  - Absolute filesystem path to the extracted source code directory (e.g., `/tmp/thread-trace/workspaces/<scan_id>/`).
  - Guaranteed by Dev B's extraction service to be sanitized, verified, and free of Zip Slip traversal attacks.
  - Mounted into scanner environments strictly as **read-only** (`:ro`).
- **Scan Configuration Options (Optional Kwargs / Context):**
  - `timeout_seconds: int = 60` — Per-scanner execution timeout (orchestrator applies `SCAN_TIMEOUT_SECONDS`).
  - `custom_rules_dir: str | None = None` — Optional path to custom YAML/AST rule packs.
  - `excluded_paths: list[str] = []` — List of directories to skip (e.g., `tests`, `node_modules`).

---

## 4. Raw Finding Dictionary Shape & Normalized Finding Contract

### 4.1 Raw Finding Output & Adapter Normalization
Scanners produce `findings` as `list[dict[str, Any]]` (either inside `ScannerExecutionResult.findings` or directly for legacy compatibility). `app.services.scanner_adapter.normalize_raw_finding` validates, redacts, and normalizes each raw dictionary into Dev B's canonical `Finding` Pydantic model (`backend/app/schemas/finding.py`).

Each item in `findings` should provide:
- `scanner` or `tool`: `str` (mirrored on `Finding` so both `scanner` and `tool` are populated)
- `domain`: `str` (preserved as a validated non-empty string, not restricted to a fixed enum; canonical Dev C domain titles are supported)
- `rule_id`: `str`
- `title`: `str`
- `severity`: `"critical" | "high" | "medium" | "low"` (aliases like `error`, `warning`, `info`, `moderate`, `informational` are coerced by `scanner_adapter`)
- `file`: relative path string within workspace (forward slashes `/`, no `../`)
- `line`: `int | None` (1-indexed positive integer, or `None` for file/manifest-level findings)
- `evidence`: short snippet (credential-like tokens are redacted before storage/AI)
- `confidence`: `"low" | "medium" | "high"` (or numeric score `0..1`, coerced to `low | medium | high`)
- `explanation`: `str | None` (optional; enriched by AI service)
- `recommendation`: `str | None` (optional; enriched by AI service)

### 4.2 Normalized `Finding` Field Alignment Table (`backend/app/schemas/finding.py`)
| Field Name | Type | Requirement | Constraints / Formatting |
|---|---|---|---|
| `id` | `str` | Required | Assigned/normalized by backend (e.g., `<scan_prefix>-<seq>` or `find_<uuid4_hex>`) |
| `domain` | `str` | Required | Non-empty domain string (max 120 chars; supports the 5 canonical Dev C domain titles) |
| `rule_id` | `str` | Required | Prefixed rule identifier (e.g., `bandit.B501`, `semgrep.xss`) |
| `title` | `str` | Required | Human-readable title (redacted; scanner spec targets max 150 chars, backend clamps at 200) |
| `severity` | `Literal["critical", "high", "medium", "low"]` | Required | Strictly lowercase severity tier (aliases coerced by `scanner_adapter`) |
| `file` | `str` | Required | Relative path within workspace, forward slashes (`/`), no `../` |
| `line` | `int \| None` | Optional | 1-indexed positive int, or `None` for package/manifest-level findings |
| `evidence` | `str` | Required | Code snippet or advisory statement, **strictly redacted** (max 1,000 chars for AI context) |
| `confidence` | `Literal["high", "medium", "low"]` | Required | Normalized value: `"high"`, `"medium"`, or `"low"` (aliases and `0..1` floats coerced) |
| `explanation` | `str \| None` | Optional | Initialized to `None` or tool doc; enriched additively by AI service |
| `recommendation` | `str \| None` | Optional | Initialized to default mitigation or `None`; enriched additively by AI |
| `tool` | `str` | Required | Tool name: `"semgrep"`, `"bandit"`, `"gitleaks"`, `"osv-scanner"`, `"secrets"`, `"dependency"`, `"custom-rules"` |
| `scanner` | `str \| None` | Optional | Scanner identifier; automatically mirrored with `tool` by `Finding` |

---

## 5. Scanner Execution Status

Internal scanner execution status uses `ScannerStatus` / `ScannerExecutionStatus`:
- `"success"`: Scanner completed successfully, findings parsed and normalized.
- `"partial"`: Scanner completed with warnings on certain files, returning valid findings for the remainder.
- `"failed"`: Scanner failed to execute, crashed, or timed out (`ScannerExecutionSummary` records failure; non-standard aliases like `error`, `timeout`, `timed_out` are coerced to `"failed"` by `scanner_adapter`).
- `"skipped"`: Scanner skipped because workspace contains no compatible files (e.g., skipping Bandit when no Python files exist).

Public scan job lifecycle (`ScanStatus` in `backend/app/schemas/scan.py`) remains separated:
- `pending`, `processing`, `completed`, `failed` (plus internal lifecycle tracking for `PARTIAL_SUCCESS` / `TIMEOUT` mapped cleanly into `scanner_results` and `warnings`).

---

## 6. Error-Handling Contract & Resilience

Scanners must fail gracefully without bringing down the FastAPI application or blocking other scanners:

```
                  +--------------------------------+
                  | Dev B Orchestrator (scan_all)  |
                  +--------------------------------+
                      |         |            |
         +------------+         |            +-------------+
         |                      |                          |
         v                      v                          v
  [ Semgrep Scanner ]   [ Bandit Scanner ]       [ Gitleaks Scanner ]
     (Completed)           (Syntax Error)             (Completed)
         |                      |                          |
         v                      v                          v
   Status: success       Status: failed             Status: success
   12 Findings           0 Findings, Log Error      3 Findings
         |                      |                          |
         +----------------------+--------------------------+
                                |
                                v
               Aggregated Scan Result: partial / completed with warnings
               15 Total Normalized Findings
               1 Logged Tool Failure (Bandit)
```

### 6.1 Exception Hierarchy
Dev C provides standard exception classes in `backend/app/scanners/base_scanner.py`:
- `ScannerError(Exception)`: Base exception for all scanner failures.
- `ScannerTimeoutError(ScannerError)`: Raised when a scanner exceeds its timeout.
- `ScannerDependencyMissingError(ScannerError)`: Raised if the scanner CLI or container cannot be reached.
- `ScannerExecutionError(ScannerError)`: Raised when a scanner exits with an unexpected fatal error code.

### 6.2 Orchestration Resilience Guarantee
- Dev B's orchestration and adapter services (`scan_service.py`, `scanner_adapter.py`) wrap each scanner call in an isolated timeout and exception handler.
- If Bandit fails or raises a `ScannerExecutionError` (e.g., due to unparseable syntax in target code), the adapter logs the warning, records Bandit's summary status as `"failed"`, and continues collecting results from Semgrep, Secrets, and Dependency scanners.

---

## 7. Timeout & Resource-Limit Settings

Interface settings integrate with `backend/app/core/config.py` using environment variable overrides:

| Config Parameter | Default Value | Description |
|---|---|---|
| `SCAN_TIMEOUT_SECONDS` | `300` | Backend per-scanner orchestration timeout in `Settings`. |
| `SCANNER_TIMEOUT_SECONDS` | `60` | Hard timeout per scanner module / container execution. |
| `SCANNER_MEMORY_LIMIT` | `"1.5g"` | Max container memory allocated per scanner instance. |
| `SCANNER_CPU_LIMIT` | `"1.5"` | Max CPU cores allocated per scanner instance. |
| `SCANNER_PIDS_LIMIT` | `100` | Process limit preventing fork bombs. |
| `SCANNER_MAX_OUTPUT_BYTES` | `10485760` (10 MB) | Max stdout JSON payload parsed by scanner adapter. |

---

## 8. AI Context Boundary & Sanitization Contract

External AI models (e.g., OpenAI-compatible endpoints, Gemini, Claude) used in Thread Trace for explanation and remediation must be strictly isolated from sensitive source code:

### 8.1 Forbidden AI Payloads
Under NO circumstances may any scanner or backend service transmit:
- Entire source-code files or raw repository directory archives.
- Unredacted credentials, API keys, passwords, or connection strings.
- Internal host paths, environment variables, or database connection strings.

### 8.2 Sanitized AI Payload Schema (`AIFindingContext`)
When Dev B's `backend/app/ai/ai_service.py` invokes the AI model (`AIService.explain()` or `AIService.enrich_finding()`), it constructs and validates an `AIFindingContext` strictly from normalized finding metadata (`prepare_context` / `create_ai_finding_context` + `validate_context`), applying secret redaction (`BaseScanner.redact_evidence` + `app.core.security.redact_text`) and 1,000-character evidence bounding:

```json
{
  "id": "find_a1b2c3d4e5f67890",
  "finding_id": "find_a1b2c3d4e5f67890",
  "scanner": "semgrep",
  "domain": "Web Application Security",
  "rule_id": "semgrep.python.fastapi.security.sql-injection-format-string",
  "title": "SQL Query Formatted with Untrusted Input",
  "severity": "high",
  "file": "backend/app/api/routes/users.py",
  "line": 42,
  "confidence": "high",
  "evidence": "query = f\"SELECT * FROM users WHERE email = '{user_input}'\""
}
```

AI generation is strictly additive (`AIEnrichmentResult`):
- Output from AI populates `finding.explanation` and `finding.recommendation` (after response redaction and length clamping).
- AI output CANNOT alter the verified scanner evidence, severity, rule ID, or file location, nor add hallucinated finding IDs.

---

## 9. Ownership Boundaries (Dev B vs. Dev C)

To ensure clarity and prevent team conflicts:

| Component / Subsystem | Dev B (Person 2 — Backend) | Dev C (Person 3 — Cybersecurity & DevOps) |
|---|---|---|
| **Archive Ingestion & Extraction** | Implements `extraction_service.py` & upload API | Defines security limits (`specs/ZIP_ARCHIVE_SECURITY_SPEC.md`) & tests |
| **Finding Schema (`finding.py`)** | Owns Pydantic model definition & coercion | Defines normalization standard & mapping rules |
| **Scanner Interface (`base_scanner.py`)** | Imports and calls `scanner.scan()` via `scanner_adapter.py` | Implements `BaseScanner` interface & exceptions |
| **Scanner Adapters (`app/scanners/*`)** | Consumes normalized output | Implements Semgrep, Bandit, Secrets/Gitleaks, Dependency/OSV adapters |
| **Orchestration (`scan_service.py`)** | Implements asynchronous scan orchestrator | Provides concurrency & resource guidelines |
| **AI Integration (`ai_service.py`, `prompts.py`)** | Implements async AI client, error handling, batch prompts | Defines `AIFindingContext` boundary, redaction validation & prompt guards |
| **Containerization & Docker** | Implements backend API Dockerfile | Implements dedicated scanner Dockerfiles & Compose security |
| **Database & API Routes** | Implements MongoDB models, routes, endpoints | Consumes finding contracts |
| **Security Testing** | Implements API unit & route tests | Implements fixtures, false-positive & container security tests |

---

## 10. Cross-Developer Dependencies, Alignment Status & Pending Questions

To prevent assumptions, breaking interface shifts, and ownership conflicts across workstreams, all shared touchpoints between Dev A, Dev B, and Dev C are tracked with explicit alignment statuses:

### 10.1 Shared Interface Matrix

| Shared Interface | Components Involved | Owners / Stakeholders | Current Status | Alignment Details / Invariant |
|---|---|---|---|---|
| **Finding Schema Contract** | `backend/app/schemas/finding.py`<br>`backend/app/services/scanner_adapter.py` | Dev B (Schema Owner)<br>Dev C (Producer)<br>Dev A (Consumer) | **AGREED** | `Finding` uses `Literal` `severity` and `confidence` (coerced from aliases/numeric scores in `scanner_adapter.py`), mirrors `scanner` and `tool`, and validates `domain` as a non-empty string. |
| **Domain Taxonomy & Naming** | `specs/CYBERSECURITY_DOMAINS_SPEC.md`<br>`backend/app/api/routes/findings.py` | Dev C (Taxonomy Owner)<br>Dev A (Filter UI)<br>Dev B (Query Parameter) | **AGREED / COMPATIBLE** | `domain` is preserved as a validated non-empty string rather than a fixed enum so canonical domain display strings work seamlessly. |
| **Scan Status Nomenclature** | `backend/app/schemas/scan.py`<br>`backend/app/scanners/base_scanner.py` | Dev B (Scan API Owner)<br>Dev A (UI Progress)<br>Dev C (Scanner Module) | **AGREED (Separated)** | Public scan job status (`pending`, `processing`, `completed`, `failed`) is owned by Dev B. Tool execution status (`success`, `partial`, `failed`, `skipped`) is tracked per scanner in `ScannerExecutionSummary`. |
| **Archive Ingestion & Security** | `backend/app/services/extraction_service.py`<br>`backend/app/utils/file_utils.py`<br>`specs/ZIP_ARCHIVE_SECURITY_SPEC.md` | Dev B (Implementation Owner)<br>Dev C (Security Reqs / Tests) | **IMPLEMENTED / VERIFIED** | Backend enforces bounded archive upload/extraction limits (`100MB` upload, `5000` entries, `250MB` extracted, `100:1` ratio, path traversal & symlink protection). |
| **Scanner Container Execution Architecture** | `docker-compose.yml`<br>`backend/Dockerfile`<br>`specs/SECURE_SCAN_EXECUTION_SPEC.md` | Dev C (DevOps / Container Security)<br>Dev B (Backend Deployment) | **PENDING ARCHITECTURAL DECISION** | Deciding between dedicated ephemeral scanner containers spawned via Docker socket vs. a dedicated scanner sidecar service vs. multi-stage binary bundling. |
| **AI Sanitization Context Interface** | `backend/app/ai/ai_service.py`<br>`backend/app/ai/prompts.py` | Dev B (AI Service Owner)<br>Dev C (Security / Redaction Spec) | **INTEGRATED** | `AIService` enforces `AIFindingContext` sanitization, redaction, and 1,000-char evidence bounding before async provider calls (`explain()` and `enrich_finding()`). |

---

## 11. Historical & Open Alignment Questions for Teammates

### Notes / Questions for Dev B (Backend Developer):
1. **Finding Schema Refinements:** *(Resolved: `confidence` is `Literal["low", "medium", "high"]` with coercion in `scanner_adapter.py`; `domain` remains a validated non-empty string.)*
2. **Scanner Execution Return Envelope:** *(Resolved: `BaseScanner.scan(workspace)` prefers `ScannerExecutionResult` while `scanner_adapter.py` retains temporary compatibility for `list[dict]`.)*
3. **Scanner Packaging & Invocation in Docker:**
   - In `docker-compose.yml`, should Dev C introduce a dedicated `scanner` container service communicating via asynchronous job queues / shared volumes, or package scanner CLI binaries (Semgrep, Bandit, Gitleaks, OSV-Scanner) into a specialized scanner worker container?
4. **Archive Security Invariants:** *(Resolved: `Settings` in `backend/app/core/config.py` configures `max_upload_size=104857600`, `max_archive_entries=5000`, `max_extracted_size=262144000`, `max_compression_ratio=100.0`.)*

### Notes / Questions for Dev A (Frontend Developer):
1. **Domain Filter Values in UI:**
   - Confirm whether frontend filter controls and `/api/scans/{scanId}/findings?domain=...` use full display titles (e.g. `"Web Application Security"`) consistently across all views.
2. **Null Line Number Display:**
   - Confirm all finding cards/detail views handle `line: null` (manifest-wide and file-wide vulnerabilities) by rendering `"File-level"` or `"Manifest-level"`.
3. **Severity & Confidence Badges:**
   - Confirm whether summary/badge views require confidence counts in addition to severity counts (`critical`, `high`, `medium`, `low`).
