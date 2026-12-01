# Backend <-> Scanner Service Interfaces Specification — Dev C (Person 3) & Dev B (Person 2)

- **Document:** `docs/SERVICE_INTERFACES_DEV_C.md`
- **Project:** Thread Trace — Source-Code Vulnerability Detection Platform
- **Owner:** Dev C / Person 3 (Cybersecurity, Scanner Integration & DevOps)
- **Collaborator:** Dev B / Person 2 (Backend Developer)
- **Status:** Reconciled Interface Specification (Backend + Scanner Merge)
- **Version:** 2.0.0

---

## 1. Executive Summary & Purpose

This document defines the architectural and interface contracts between the **scanner modules, custom rules, normalization, and container infrastructure** (owned by Dev C / Person 3 under `backend/app/scanners/`, `backend/Dockerfile.scanner`, `docker-compose.yml`, and `scripts/cleanup_workspaces.py`) and the **backend scan orchestration, adapter, AI, persistence, and API services** (owned by Dev B / Person 2).

Adherence to this contract guarantees:
1. **Loose Coupling:** The backend orchestrator treats all scanners uniformly via the `BaseScanner` abstraction and `ScannerExecutionResult` without coupling to tool-specific CLI invocations.
2. **Defensive Error Handling:** Individual scanner crashes, non-zero exits, or timeouts do not disrupt other scanner executions or compromise API reliability.
3. **Strict AI & Secret Boundaries:** External AI integration receives only sanitized, redacted finding metadata (`AIFindingContext`), never raw repositories, full source files, or unmasked credentials.
4. **Zero-Execution Guarantee:** Uploaded source code and build/package manifests (`setup.py`, `package.json`, `Makefile`, etc.) are inspected statically and never executed.
5. **Clean Ownership:** Clear division of responsibilities prevents architectural divergence between Dev B (Person 2) and Dev C (Person 3).

---

## 2. Common Scanner Interface Contract (`BaseScanner`)

All scanner adapters live under `backend/app/scanners/` and inherit from `BaseScanner` (`backend/app/scanners/base_scanner.py`):

```python
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field

ScannerStatusType = Literal["success", "partial", "failed", "skipped"]

class ScannerStatus(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"

class BaseScanner(ABC):
    """Abstract base class for all Thread Trace security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique identifier of the scanner (e.g., 'semgrep', 'bandit', 'secrets', 'dependency', 'custom-rules')."""
        raise NotImplementedError

    @property
    def scanner_name(self) -> str:
        """Alias for the scanner name property."""
        return self.name

    @abstractmethod
    async def scan(self, workspace: str) -> ScannerExecutionResult:
        """Execute static analysis against an isolated workspace directory."""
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
        """Construct a ScannerExecutionResult populated with this scanner's name and bounded error."""
        ...
```

`BaseScanner` also provides shared static security utilities:
- `sanitize_path(raw_path, workspace_path)` -> POSIX relative path or `"[REJECTED_OUTSIDE_WORKSPACE]"` / `"[INVALID_PATH]"` / `"[UNKNOWN_PATH]"`
- `redact_evidence(evidence)` -> masks AWS access keys, GitHub PATs, private keys, Slack webhooks, and Bearer tokens
- `bound_evidence(evidence, max_chars=1000)` -> truncates evidence to `max_chars` with `"..."`
- `bound_error(error, max_chars=1000)` -> trims and bounds diagnostic error messages
- `parse_json_safely(raw_text)` -> safely extracts JSON objects or arrays from CLI output

### 2.1 Exception Hierarchy (`backend/app/scanners/base_scanner.py`)
- `ScannerError(Exception)`: Base exception for all scanner execution errors.
- `ScannerTimeoutError(ScannerError)`: Raised when scanner execution exceeds its timeout.
- `ScannerDependencyMissingError(ScannerError)`: Raised when a scanner binary or runtime dependency is missing.
- `ScannerExecutionError(ScannerError)`: Raised when a scanner process exits with an unexpected fatal error.

---

## 3. Scanner Execution Result Contract (`ScannerExecutionResult`)

Every scanner adapter returns a typed `ScannerExecutionResult` (`app.scanners.base_scanner.ScannerExecutionResult`):

```python
class ScannerExecutionResult(BaseModel):
    scanner_name: str = Field(..., min_length=1)
    status: Literal["success", "partial", "failed", "skipped"]
    findings: list[dict[str, Any]] = Field(default_factory=list)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    error: str | None = Field(default=None)
```

### Status Semantics & Backend Compatibility
- `"success"`: Scanner completed successfully, findings parsed.
- `"partial"`: Scanner completed with warnings on a subset of files/rules while preserving valid findings.
- `"failed"`: Scanner failed to execute, crashed, or timed out.
- `"skipped"`: Scanner skipped because workspace contains no applicable files (e.g., no `.py` files for Bandit, no manifests for DependencyScanner).
- `app.schemas.scan.ScannerExecutionResult` mirrors this shape and adds `.to_summary(normalized_count=...)` returning `ScannerExecutionSummary`.
- `app.services.scanner_adapter.coerce_scanner_result()` accepts `ScannerExecutionResult` (from either module), matching dicts/objects, or legacy `list[dict]` return values, coercing non-standard status aliases (`ok`, `error`, `timeout`, `timed_out`).
- Public scan job lifecycle (`ScanStatus` in `backend/app/schemas/scan.py`) remains separated: `pending`, `processing`, `completed`, `failed`, with per-tool outcomes tracked in `scanner_results` and `warnings`.

---

## 4. Individual Scanner Adapters

Thread Trace implements five static analysis modules under `backend/app/scanners/` (plus `MockScanner` in `app.services.scanner_adapter` when `SCANNER_MODE=mock`):

| Scanner Adapter | Implementation File | Engine / CLI | Actual Constructor Parameters | Execution Scope |
|---|---|---|---|---|
| **SemgrepScanner** | `backend/app/scanners/semgrep_scanner.py` | `semgrep --json` | `(binary_path="semgrep", rules="p/owasp-top-ten", timeout_seconds=60.0, max_output_bytes=10MB, max_target_bytes=1000000, allow_skip_if_missing=False)` | Polyglot AST pattern matching (defaults to `/app/rules/owasp-top-ten.yml` if present or `SEMGREP_RULES`). |
| **BanditScanner** | `backend/app/scanners/bandit_scanner.py` | `bandit -f json` | `(binary_path="bandit", timeout_seconds=60.0, max_output_bytes=10MB, excluded_paths=".venv,venv,env,node_modules,tests,__pycache__,.pytest_cache", config_path=None, allow_skip_if_missing=False)` | Python-specific AST security linting. |
| **SecretsScanner** | `backend/app/scanners/secrets_scanner.py` | `gitleaks dir --no-git` | `(binary_path="gitleaks", timeout_seconds=60.0, max_output_bytes=10MB, config_path=None, allow_skip_if_missing=False)` | Hardcoded credential, secret, and high-entropy token detection (`name="secrets"`). |
| **DependencyScanner** | `backend/app/scanners/dependency_scanner.py` | `osv-scanner --json` | `(binary_path="osv-scanner", timeout_seconds=60.0, max_output_bytes=10MB, allow_skip_if_missing=False, offline=True)` | Known CVE/GHSA advisory matching against dependency manifests and lockfiles (`name="dependency"`). |
| **CustomRulesScanner** | `backend/app/scanners/custom_rules/scanner.py` | In-process Python AST & regex | `(registry=None, timeout=60)` | Modular in-house rule packs across five domains (`name="custom-rules"`). |

---

## 5. Custom Rules Architecture & Worker Runner

### 5.1 Custom Rules Engine (`backend/app/scanners/custom_rules/`)
- **Base Class (`BaseCustomRule` in `base_rule.py`):** Defines `rule_id`, `title`, `description`, `domain`, `canonical_domain`, `severity`, `confidence`, `file_extensions`, optional `cwe_id: int | None`, `raw_category`, and `evaluate(file_path, content, lines)`.
- **Modular Packs:**
  - `custom.secrets.*`: Hardcoded credentials, API keys, database connection strings.
  - `custom.web.*`: SQL injection, command injection, path traversal, insecure deserialization.
  - `custom.network.*`: Disabled TLS verification, cleartext HTTP endpoints.
  - `custom.auth.*`: Weak password hashing, hardcoded JWT secrets.
  - `custom.config.*`: Debug mode enabled, insecure CORS wildcards, unpinned dependencies.
- **Registry:** Registered via `register_all_custom_rules(default_registry)` in `backend/app/scanners/custom_rules/__init__.py`.

### 5.2 Worker Runner & Suppression (`backend/app/scanners/worker_runner.py`, `suppression.py`)
`worker_runner.py` provides both an async programmatic runner and the container CLI entrypoint (`python -m app.scanners.worker_runner`):
- **CLI flags:** `--workspace`, `--output`, `--scanners` (`semgrep,bandit,secrets,dependency,custom_rules,all`), `--timeout` (default `60`), `--check-tools`, `--raw`.
- **Execution:** `run_scanners(workspace, selected_scanners, timeout=60)` runs selected scanners concurrently with per-scanner exception isolation.
- **Post-processing (`process_and_normalize_results`):**
  1. Normalizes raw findings via `normalize_scanner_result()` (`backend/app/scanners/normalizer.py`).
  2. Deduplicates overlapping findings via `deduplicate_findings()` using `TOOL_PRIORITY` (`gitleaks: 10`, `bandit: 9`, `osv-scanner: 8`, `semgrep: 7`, `custom-rules: 5`, `unknown: 1`).
  3. Applies suppression rules via `apply_suppressions()` (preventing silent suppression of `critical` findings unless `allow_critical=True`).
  4. Applies `redact_secrets()` before emitting the JSON payload.

---

## 6. Finding Normalization & Canonical `Finding` Schema

Disparate scanner outputs are normalized into the canonical `Finding` Pydantic model (`backend/app/schemas/finding.py`) by `backend/app/scanners/normalizer.py` (in the worker pipeline) or `backend/app/services/scanner_adapter.py` (in the backend service pipeline):

```python
FindingSeverity = Literal["critical", "high", "medium", "low"]
FindingConfidence = Literal["low", "medium", "high"]

class Finding(BaseModel):
    id: str                                # find_<uuid4_hex> or <scan_prefix>-<seq>
    domain: str                            # Non-empty domain string (<=120 chars)
    rule_id: str                           # Prefixed rule ID (e.g., bandit.B608)
    title: str                             # Vulnerability title
    severity: FindingSeverity              # "critical" | "high" | "medium" | "low"
    file: str                              # Workspace-relative POSIX path (/)
    line: int | None = None                # 1-indexed line or None for file/manifest findings
    evidence: str                          # Redacted snippet
    confidence: FindingConfidence          # "low" | "medium" | "high"
    explanation: str | None = None         # Optional; enriched additively by AI service
    recommendation: str | None = None      # Optional; enriched additively by AI service
    tool: str                              # Scanner engine identifier
    scanner: str | None = None             # Mirrored with tool via model_validator
    raw_category: str | None = None        # Original tool category when available
    cwe: str | None = None                 # Normalized CWE identifier when genuinely available (never fabricated)
```

`public_finding(document)` in `backend/app/schemas/finding.py` validates, coerces severity/confidence, applies `redact_text()` defensively on narrative/evidence text, extracts `cwe` only when genuinely present (`cwe`, `cwe_id`, or `metadata.cwe`), and emits `PUBLIC_FINDING_FIELDS` for MongoDB storage, API responses, and reports.

---

## 7. Two-Tier Domain Taxonomy Mapping

Thread Trace supports two domain layers (validated as a non-empty string on `Finding.domain` rather than a rigid enum so both layers work seamlessly):
1. **User-Facing Display Taxonomy (5 Project-Level Domains):**
   - `Secrets & Sensitive Information Management`
   - `Web Application Security`
   - `Network & Communication Security`
   - `Authentication & Access Control`
   - `Dependency & Configuration Security`
2. **Canonical Backend Identifiers (10 Normalized Categories):**
   - `secrets`
   - `injection`, `input_validation`, `other`
   - `cryptography`, `logging`
   - `authentication`, `authorization`
   - `dependencies`, `configuration`

---

## 8. Timeout, Execution & Resource Limits

| Resource Parameter | Implemented Value | Enforcement Mechanism / Location |
|---|---|---|
| `SCAN_TIMEOUT_SECONDS` | `300` | Backend `Settings.scan_timeout_seconds` (`backend/app/core/config.py`) used by `scanner_adapter.run_scanners()` |
| `SCANNER_TIMEOUT_SECONDS` | `60` | Per-scanner timeout in `worker_runner.py` / scanner adapters & `.env.example` |
| `GLOBAL_SCAN_TIMEOUT_SECONDS` | `300` | Global scan timeout setting in `.env.example` & `docker-compose.yml` |
| `MAX_CONCURRENT_SCANS` | `2` | Asyncio semaphore in `backend/app/services/scan_service.py` |
| **Scanner Container Memory** | `1536m` (`memswap_limit: 1536m`) | `docker-compose.yml` (`scanner` service) |
| **Scanner Container CPUs** | `2.0` | `docker-compose.yml` (`scanner` service) |
| **Scanner Container PIDs** | `100` | `docker-compose.yml` (`scanner` service) |
| **Scanner `/tmp` tmpfs** | `64 MB` (`noexec,nosuid`) | `docker-compose.yml` (`scanner` service) |
| **Max Stdout Buffer** | `10 MB` (`10485760` bytes) | Scanner CLI adapters (`max_output_bytes`) |
| **Evidence Character Cap** | `1,000` chars (normalizer & AI); `2,000` chars (`scanner_adapter`) | `BaseScanner.bound_evidence()`, `bound_evidence()`, `AIFindingContext`, `clamp_text()` |

---

## 9. Scanner Failure Semantics & Isolation

- **`BaseScanner.safe_scan()`:** Wraps `scan()` so unexpected Python exceptions become a structured `ScannerExecutionResult(status="failed", ...)`.
- **CLI Subprocess Isolation:** Individual adapters handle `CalledProcessError`, `TimeoutExpired`, `FileNotFoundError`, and malformed JSON outputs cleanly without crashing the worker or orchestrator.
- **Status Aggregation (`aggregate_scanner_statuses`):**
  - Empty or all `skipped` -> `"skipped"`
  - All `failed` -> `"failed"`
  - Mix with any `failed` or `partial` -> `"partial"`
  - All executed `success` (with or without `skipped`) -> `"success"`
- **Backend Orchestrator Isolation (`scanner_adapter.run_scanners`):** Wraps each scanner invocation in `asyncio.wait_for()` and `try/except`, logging failures as warnings and preserving findings from all surviving scanners.

---

## 10. Secret Redaction & AI Context Boundary

### 10.1 Centralized Security Utilities (`backend/app/core/security.py`)
`backend/app/core/security.py` combines Dev C's `RedactionEngine` and Dev B's backend sanitization helpers:
- `RedactionEngine.redact(text)` / `redact_secrets(text)` / `sanitize_log(msg)`:
  - AWS Access Keys (`AKIA...`) -> `AKIA****************`
  - GitHub PATs (`gh[pousr]_...`, `github_pat_...`) -> `[REDACTED_GITHUB_TOKEN]`
  - Multiline private key blocks (`-----BEGIN ... PRIVATE KEY-----...-----END ... PRIVATE KEY-----`) -> `[REDACTED_PRIVATE_KEY]`
  - Database connection URIs (`postgres://user:pass@host`) -> `postgres://user:********@host`
  - Stripe live keys (`sk_live_...`) -> `[REDACTED_STRIPE_KEY]`
  - OpenAI-style keys (`sk-...`) -> `[REDACTED]`
  - Slack webhooks -> `https://hooks.slack.com/services/[REDACTED]` and Slack tokens (`xox...`) -> `[REDACTED_SLACK_TOKEN]`
  - Bearer tokens -> `Bearer [REDACTED_BEARER_TOKEN]`
- `contains_unmasked_secret(text)`: Detects unmasked AWS, GitHub, private key, Stripe, Slack, or OpenAI-style credentials.
- `redact_text(value)` and `clamp_text(value, limit)`: Used by `app.core.logging.RedactingFilter`, `scan_service`, `scanner_adapter`, `ai_service`, `prompts`, and `public_finding`; runs `RedactionEngine.redact` plus short Bearer token, header-only private key, and generic `key=value` assignment masking while preserving already-redacted markers.
- `bound_evidence(evidence, max_chars=1000)`: Strips null bytes and bounds evidence strings to `max_chars`.

### 10.2 AI Context Boundary (`backend/app/ai/ai_service.py`, `backend/app/ai/prompts.py`)
- **Forbidden AI Payloads:** Raw source files, repository archives, database URIs, internal environment variables, and unredacted credentials are never transmitted to AI providers.
- **Sanitized Context (`AIFindingContext`):** `AIService.prepare_context()` / `create_ai_finding_context()` and `validate_context()` enforce field allowlisting, `BaseScanner.redact_evidence()` + `redact_text()`, and a 1,000-character evidence limit (with validators rejecting unmasked AWS keys, GitHub PATs, or private key blocks).
- **Additive Enrichment (`AIEnrichmentResult`):** `AIService.explain()` and `AIService.enrich_finding()` only populate `finding.explanation` and `finding.recommendation` (redacted and clamped to 2,000 characters). AI responses cannot alter verified findings or introduce hallucinated finding IDs.

---

## 11. Workspace, Retention & Container Security

- **Workspace Layout (`backend/app/scanners/workspace.py`):**
  - `WorkspaceManager` validates scan IDs (`^[0-9a-zA-Z\-_]{8,64}$`, raising `WorkspaceSecurityError` on traversal) and provisions `<WORKSPACE_BASE_DIR>/<scan_id>/source/` and `<WORKSPACE_BASE_DIR>/<scan_id>/output/raw_results.json`.
  - Automated TTL cleanup is provided by `WorkspaceManager.cleanup_expired_workspaces()` and `scripts/cleanup_workspaces.py` (`WORKSPACE_TTL_SECONDS=1800`).
- **Docker Compose Segregation (`docker-compose.yml` & `backend/Dockerfile.scanner`):**
  - **4 Services:** `frontend` (`app-net`), `backend` (`app-net`, `db-net`, `scanner-net`), `mongodb` (`db-net`), `scanner` (`scanner-net`).
  - **Scanner Hardening:** Non-root `10001:10001`, `read_only: true`, writable `/tmp` tmpfs (`64MB`, `noexec,nosuid`), `cap_drop: ALL`, `no-new-privileges:true`, no `docker.sock`.
  - **Network Airgap:** `db-net` and `scanner-net` are both `internal: true`; `scanner` cannot reach MongoDB or the internet, while `backend` retains external egress on `app-net` (supporting external MongoDB Atlas via `${MONGODB_URI:-mongodb://mongodb:27017}` and external AI APIs).
  - **Secret Quarantine:** `scanner` receives zero `MONGODB_URI`, `DATABASE_NAME`, `AI_API_KEY`, or `JWT_SECRET` environment variables.

---

## 12. Ownership & Integration Status Matrix

| Subsystem | Owner | Current Status | Notes / Pending Integration Work |
|---|---|---|---|
| **Archive Ingestion & Zip Security** | Dev B (impl) / Dev C (specs & tests) | **IMPLEMENTED** | `extraction_service.py` & `file_utils.py` enforce 100 MB upload, 5,000 entries, 250 MB extracted, 100:1 ratio, symlink & traversal checks. |
| **Scanner Adapters & Custom Rules** | Dev C | **IMPLEMENTED** | All 5 scanners (`semgrep`, `bandit`, `secrets`, `dependency`, `custom-rules`) and `worker_runner.py` implemented under `backend/app/scanners/`. |
| **Finding Normalization & Schema** | Dev B (schema) / Dev C (normalizer) | **RECONCILED (Schema)** / **PENDING UNIFICATION (Callers)** | `backend/app/schemas/finding.py` preserves `scanner`, `tool`, `raw_category`, and optional `cwe`. `normalizer.py` and `scanner_adapter.py` are not yet unified (`scanner_adapter.py` does not yet pass `raw_category`/`cwe`, clamps evidence at 2,000 vs 1,000, and omits `CustomRulesScanner`). |
| **Backend -> Scanner Container Dispatch** | Dev B & Dev C | **PENDING INTEGRATION** | `scan_service.py` still extracts to `UPLOAD_DIRECTORY/<scan_id>/workspace` and calls `scanner_adapter.run_scanners()` in-process rather than provisioning `WorkspaceManager` (`WORKSPACE_BASE_DIR`) and dispatching scans to the `scanner` service / `worker_runner.py`. Also `backend/Dockerfile` installs `requirements.txt` without scanner CLI binaries. |
| **AI Context Boundary & Enrichment** | Dev B (AI service) / Dev C (boundary spec) | **INTEGRATED & VERIFIED** | `AIService` enforces `AIFindingContext` sanitization, redaction, and 1,000-char evidence bounds. |
| **Container & Compose Topology** | Dev C (backend/scanner/compose) / Dev A (frontend) | **PARTIALLY BLOCKED (Frontend Build)** | `scanner`, `backend`, and `mongodb` Compose configs are aligned and hardened; however `frontend/Dockerfile` was deleted in commit `8d1bfc8`, so `docker compose build frontend` requires a Dockerfile in `./frontend` before full-stack Compose builds succeed. |

---

## 13. Scanner Limitations & Operational Guidance

- **Static Analysis Scope:** SAST and regex/AST rules detect patterns and known dependency advisories; they do not prove runtime exploitability or replace manual security review.
- **Supported Targets:** Python, JS/TS, Go, Java, Ruby, C/C++, Dockerfiles, YAML, JSON, and supported dependency manifests/lockfiles (`requirements.txt`, `package.json`, `package-lock.json`, `pyproject.toml`, `go.mod`, etc.).
- **Unsupported Targets:** Compiled binaries (`.exe`, `.so`), encrypted archives, and media assets.
- **Offline Scanner Databases:** In containerized mode (`backend/Dockerfile.scanner`), Semgrep uses `/app/rules/owasp-top-ten.yml` and OSV-Scanner runs with `OSV_SCANNER_OFFLINE=true` against `/app/osv-db`.
