import json

SYSTEM_PROMPT = (
    "You explain security findings that a scanner has already reported for Thread Trace. "
    "Use only the finding fields in the user message. "
    "Do not invent vulnerabilities, files, rules, line numbers, or evidence. "
    "Do not ask for or assume source code. "
    "Do not repeat secrets; evidence is already redacted. "
    "Return JSON with this shape and no other ids: "
    '{"results":[{"id":"<finding id>","explanation":"<why this reported finding matters>",'
    '"recommendation":"<how to address this reported finding>"}]}'
)


def build_user_payload(findings: list[dict]) -> str:
    """Build the only content sent to the provider. It contains sanitized finding fields."""
    payload = []
    for finding in findings:
        payload.append(
            {
                "id": finding.get("id"),
                "scanner": finding.get("scanner"),
                "domain": finding.get("domain"),
                "rule_id": finding.get("rule_id"),
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "file": finding.get("file"),
                "line": finding.get("line"),
                "confidence": finding.get("confidence"),
                "evidence": finding.get("evidence"),
            }
        )
    return json.dumps({"findings": payload}, ensure_ascii=True)
