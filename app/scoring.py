from .models import Check, Coverage, Deduction, Finding, Score, ScorePart

SEVERITY = {"high": 0, "medium": 1, "low": 2, "info": 3}
CONFIDENCE = {"high": 0, "medium": 1, "low": 2}
WEIGHTS = {
    "windows_reference": (8, 16),
    "absolute_path": (5, 15),
    "tracked_env": (8, 16),
    "private_key": (24, 24),
    "api_key": (18, 24),
    "access_key_id": (8, 16),
    "bearer": (8, 16),
}


def rank_findings(findings: list[Finding]) -> list[Finding]:
    unique = {
        (item.rule, item.path, item.line, item.evidence, item.severity, item.confidence): item
        for item in findings
    }
    return sorted(unique.values(), key=lambda item: (
        SEVERITY[item.severity], CONFIDENCE[item.confidence], item.category != "secrets",
        item.path.casefold(), item.path, item.line or 0, item.rule,
    ))


def _risk_part(label: str, category: str, findings: list[Finding]) -> ScorePart:
    budget = 30
    points = budget
    used_by_rule: dict[str, int] = {}
    deductions: list[Deduction] = []
    for item in findings:
        if item.category != category or item.severity in {"info", "low"}:
            continue
        per_item, rule_cap = WEIGHTS[item.rule]
        used = used_by_rule.get(item.rule, 0)
        penalty = min(points, per_item, rule_cap - used)
        if penalty > 0:
            deductions.append(Deduction(title=item.title, points=penalty, path=item.path, line=item.line))
            points -= penalty
            used_by_rule[item.rule] = used + penalty
        if points == 0:
            break
    return ScorePart(label=label, points=points, maximum=budget, deductions=deductions)


def calculate_score(checks: list[Check], findings: list[Finding], coverage: Coverage) -> Score:
    missing = [Deduction(title=f"{check.label}未找到", points=10) for check in checks if check.status == "missing"]
    maximum = 40
    parts = [
        ScorePart(label="接入完整度", maximum=maximum, points=maximum - 10 * len(missing), deductions=missing),
        _risk_part("跨平台可移植性", "portability", findings),
        _risk_part("敏感信息风险", "secrets", findings),
    ]
    return Score(
        total=sum(part.points for part in parts), parts=parts,
        partial=coverage.partial or any(check.status == "unknown" for check in checks),
    )
