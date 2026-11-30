"""Rule registry shared by the readiness and comparison engines.

Rules are plain functions that inspect baselines and return zero or more findings. They are
deterministic: the same input always yields the same findings, which is what makes the
readiness score explainable and auditable. AI reasoning never changes a rule outcome.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..models import Category, Finding, Severity

# Score deduction per severity. A blocker always forces the BLOCKED classification.
SEVERITY_POINTS = {
    Severity.BLOCKER: 40,
    Severity.HIGH: 15,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Rule:
    id: str
    category: Category
    description: str
    func: Callable[..., Iterable[Finding]]


class RuleSet:
    def __init__(self) -> None:
        self._rules: dict[str, Rule] = {}

    def register(self, rule_id: str, category: Category, description: str):
        def decorator(func: Callable[..., Iterable[Finding]]):
            if rule_id in self._rules:
                raise ValueError(f"duplicate rule id {rule_id}")
            self._rules[rule_id] = Rule(rule_id, category, description, func)
            return func

        return decorator

    def __iter__(self):
        return iter(self._rules.values())

    def catalogue(self) -> list[dict[str, str]]:
        return [
            {"id": r.id, "category": r.category.value, "description": r.description}
            for r in self._rules.values()
        ]


def finding(
    rule_id: str,
    category: Category,
    severity: Severity,
    title: str,
    detail: str,
    recommendation: str,
    evidence=None,
    runbook_ids: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        title=title,
        detail=detail,
        recommendation=recommendation,
        evidence=evidence or [],
        score_impact=SEVERITY_POINTS[severity],
        runbook_ids=runbook_ids or [],
    )
