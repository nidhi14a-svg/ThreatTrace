# Backend <-> Scanner Service Interface (Person 2 & Person 3)

## Scanner Contract

All scanners live under `backend/app/scanners/` (owned by Person 3) and subclass `app.scanners.base_scanner.BaseScanner`:

```python
async def scan(self, workspace: str) -> ScannerExecutionResult | list[dict]
```

- `workspace`: Absolute path to an isolated, read-only-intended extracted source tree. Scanners must never execute uploaded source code.
- **Preferred return type**: `app.schemas.scan.ScannerExecutionResult` (or matching object/dict):
  - `scanner_name`: `str`
  - `status`: `"success" | "partial" | "failed" | "skipped"`
  - `findings`: `list[dict]`
  - `duration_seconds`: `float`
  - `error`: `str | None`
- **Temporary compatibility**: Returning `list[dict]` directly is accepted by `app.services.scanner_adapter` and coerced into `ScannerExecutionResult(status="success", ...)`.

## Raw Finding Dictionary Shape

Each item in `findings` should provide:

- `scanner` or `tool`: `str`
- `domain`: `str` (preserved as a validated non-empty string, not restricted to a fixed enum)
- `rule_id`: `str`
- `title`: `str`
- `severity`: `"critical" | "high" | "medium" | "low"` (aliases like `error`, `warning`, `info` are coerced)
- `file`: relative path string
- `line`: `int | None`
- `evidence`: short snippet (credential-like tokens are redacted before storage/AI)
- `confidence`: `"low" | "medium" | "high"` (or numeric score `0..1`, coerced to `low | medium | high`)
- `explanation`: `str | None` (optional)
- `recommendation`: `str | None` (optional)
