from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

Severity = Literal["low", "medium", "high"]

SEVERITY_ORDER: dict[Severity, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}


@dataclass(frozen=True)
class PullRequestRef:
    owner: str
    repo: str
    number: int
    head_sha: str


@dataclass(frozen=True)
class PullRequestFile:
    path: str
    status: str
    patch: str | None = None


@dataclass(frozen=True)
class AIExplanation:
    summary: str
    suggested_diff: str


@dataclass(frozen=True)
class Finding:
    code: str
    title: str
    severity: Severity
    path: str
    line: int | None
    message: str
    recommendation: str
    source: Literal["dockerfile", "kubernetes", "rbac"]
    resource: str | None = None
    ai_explanation: AIExplanation | None = None

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ReviewSummary:
    total: int
    low: int
    medium: int
    high: int


@dataclass(frozen=True)
class ReviewComment:
    path: str
    body: str
    line: int | None = None
    side: str | None = None
    subject_type: str | None = None


@dataclass(frozen=True)
class ReviewResult:
    findings: list[Finding]
    comments: list[ReviewComment] = field(default_factory=list)

    @property
    def summary(self) -> ReviewSummary:
        return ReviewSummary(
            total=len(self.findings),
            low=sum(1 for finding in self.findings if finding.severity == "low"),
            medium=sum(1 for finding in self.findings if finding.severity == "medium"),
            high=sum(1 for finding in self.findings if finding.severity == "high"),
        )

