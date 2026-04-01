from __future__ import annotations

import argparse
import os

from .ai import build_provider
from .analyzers import (
    analyze_dockerfile,
    analyze_kubernetes_file,
    looks_like_dockerfile,
    looks_like_kubernetes_manifest,
)
from .github_api import GitHubApi, GitHubApiError
from .models import Finding, PullRequestFile
from .review import build_review_result, review_body, should_fail, summary_comment_body


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-reviewer",
        description="Review changed Dockerfiles and Kubernetes files on a pull request.",
    )
    parser.add_argument("--event-path", default=os.environ.get("GITHUB_EVENT_PATH"))
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--provider", choices=("openai", "ollama", "auto", "none"), default="auto")
    parser.add_argument("--openai-model", default="gpt-5-mini")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--ollama-model", default="llama3.1")
    parser.add_argument("--fail-on", choices=("low", "medium", "high"), default="high")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.event_path or not args.repo:
        parser.error("--event-path and --repo are required unless running inside GitHub Actions.")

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        parser.error("GITHUB_TOKEN is required.")

    api = GitHubApi(token=token)
    ref = api.load_pull_request_from_event(args.event_path, args.repo)

    files = api.list_pull_request_files(ref)
    target_files = [pr_file for pr_file in files if _is_supported_file(pr_file)]

    findings: list[Finding] = []
    file_texts: dict[str, str] = {}
    patches = {pr_file.path: pr_file.patch for pr_file in target_files}

    for pr_file in target_files:
        try:
            text = api.get_file_text(ref, pr_file.path)
        except GitHubApiError:
            continue
        file_texts[pr_file.path] = text
        if looks_like_dockerfile(pr_file.path):
            findings.extend(analyze_dockerfile(text, pr_file.path))
        elif looks_like_kubernetes_manifest(pr_file.path, text):
            findings.extend(analyze_kubernetes_file(text, pr_file.path))

    provider = build_provider(
        provider_name=args.provider,
        openai_api_key=os.environ.get("OPENAI_API_KEY"),
        openai_model=args.openai_model,
        ollama_url=args.ollama_url,
        ollama_model=args.ollama_model,
    )
    provider_name = args.provider if provider is not None else "rule-only"

    result = build_review_result(findings=findings, patches=patches, file_texts=file_texts, provider=provider)
    api.upsert_summary_comment(ref, summary_comment_body(result, provider_name))

    if result.comments:
        api.create_review(ref, result.comments, review_body(result))

    return 1 if should_fail(result, args.fail_on) else 0


def _is_supported_file(pr_file: PullRequestFile) -> bool:
    if pr_file.status not in {"added", "modified", "renamed"}:
        return False
    if looks_like_dockerfile(pr_file.path):
        return True
    return pr_file.path.endswith((".yaml", ".yml"))


if __name__ == "__main__":
    raise SystemExit(main())
