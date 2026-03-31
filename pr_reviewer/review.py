from __future__ import annotations

from dataclasses import replace

from .ai import AIProvider, AIProviderError
from .models import Finding, ReviewComment, ReviewResult, SEVERITY_ORDER, Severity
from .patches import resolve_inline_anchor

SUMMARY_TITLE = "## PR Security Review"


def build_review_result(
    findings: list[Finding],
    patches: dict[str, str | None],
    file_texts: dict[str, str],
    provider: AIProvider | None = None,
) -> ReviewResult:
    enriched: list[Finding] = []
    comments: list[ReviewComment] = []

    for finding in findings:
        current = finding
        if provider is not None:
            try:
                explanation = provider.explain_finding(finding, file_texts[finding.path])
                current = replace(finding, ai_explanation=explanation)
            except AIProviderError:
                current = finding

        comments.append(_build_comment(current, patches.get(current.path)))
        enriched.append(current)

    return ReviewResult(findings=enriched, comments=comments)


def summary_comment_body(result: ReviewResult, ai_provider_name: str) -> str:
    summary = result.summary
    lines = [
        SUMMARY_TITLE,
        "",
        (
            f"Found **{summary.total}** issue{'s' if summary.total != 1 else ''}: "
            f"**{summary.high} high**, **{summary.medium} medium**, **{summary.low} low**."
        ),
        "",
        f"AI provider: `{ai_provider_name}`",
        "",
    ]

    if not result.findings:
        lines.append("No findings in changed Dockerfiles or Kubernetes manifests.")
        return "\n".join(lines)

    for finding in result.findings:
        location = f"{finding.path}:{finding.line}" if finding.line else finding.path
        lines.append(
            f"- `[{finding.severity.upper()}]` `{finding.code}` in `{location}`: {finding.title}. {finding.message}"
        )

    return "\n".join(lines)


def review_body(result: ReviewResult) -> str:
    summary = result.summary
    return (
        f"Automated PR security review finished with {summary.total} issue"
        f"{'s' if summary.total != 1 else ''} "
        f"({summary.high} high, {summary.medium} medium, {summary.low} low)."
    )


def should_fail(result: ReviewResult, fail_on: Severity) -> bool:
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[finding.severity] >= threshold for finding in result.findings)


def _build_comment(finding: Finding, patch: str | None) -> ReviewComment:
    lines = [
        f"**{finding.title}**",
        "",
        f"Severity: `{finding.severity}`",
        "",
        finding.message,
        "",
        f"Recommended fix: {finding.recommendation}",
    ]

    if finding.ai_explanation:
        if finding.ai_explanation.summary:
            lines.extend(["", f"AI explanation: {finding.ai_explanation.summary}"])
        if finding.ai_explanation.suggested_diff:
            lines.extend(["", "Suggested patch:", "```diff", finding.ai_explanation.suggested_diff, "```"])

    anchor_line = resolve_inline_anchor(patch, finding.line)
    if anchor_line is not None:
        return ReviewComment(
            path=finding.path,
            body="\n".join(lines),
            line=anchor_line,
            side="RIGHT",
        )

    return ReviewComment(
        path=finding.path,
        body="\n".join(lines),
        subject_type="file",
    )

