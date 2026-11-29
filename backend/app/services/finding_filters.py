from app.schemas.finding import canonical_domain


def finding_matches(finding: dict, filters: dict) -> bool:
    """Apply exact, case-insensitive filters. File matching is a literal substring."""
    severities = filters.get("severity") or []
    if severities and str(finding.get("severity", "")).lower() not in severities:
        return False

    domain = filters.get("domain")
    if domain and canonical_domain(str(finding.get("domain", ""))).casefold() != canonical_domain(domain).casefold():
        return False

    scanner = filters.get("scanner")
    if scanner:
        names = {str(finding.get("scanner", "")).lower(), str(finding.get("tool", "")).lower()}
        if scanner.lower() not in names:
            return False

    rule_id = filters.get("rule_id")
    if rule_id and str(finding.get("rule_id", "")).lower() != rule_id.lower():
        return False

    confidence = filters.get("confidence")
    if confidence and str(finding.get("confidence", "")).lower() != confidence.lower():
        return False

    file_name = filters.get("file")
    if file_name and file_name.lower() not in str(finding.get("file", "")).lower():
        return False

    return True
