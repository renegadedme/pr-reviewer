from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .models import PullRequestFile, PullRequestRef, ReviewComment

API_ROOT = "https://api.github.com"
SUMMARY_MARKER = "<!-- pr-reviewer-summary -->"


class GitHubApiError(RuntimeError):
    """Raised when a GitHub API request fails."""


@dataclass
class GitHubApi:
    token: str
    api_root: str = API_ROOT

    def load_pull_request_from_event(self, event_path: str, repo_slug: str) -> PullRequestRef:
        with open(event_path, "r", encoding="utf-8") as handle:
            event = json.load(handle)

        owner, repo = repo_slug.split("/", 1)
        pr = event["pull_request"]
        return PullRequestRef(
            owner=owner,
            repo=repo,
            number=int(event["number"]),
            head_sha=pr["head"]["sha"],
        )

    def list_pull_request_files(self, ref: PullRequestRef) -> list[PullRequestFile]:
        files: list[PullRequestFile] = []
        page = 1
        while True:
            payload = self._request_json(
                "GET",
                f"/repos/{ref.owner}/{ref.repo}/pulls/{ref.number}/files",
                query={"per_page": 100, "page": page},
            )
            if not payload:
                break
            files.extend(
                PullRequestFile(
                    path=item["filename"],
                    status=item["status"],
                    patch=item.get("patch"),
                )
                for item in payload
            )
            if len(payload) < 100:
                break
            page += 1
        return files

    def get_file_text(self, ref: PullRequestRef, path: str) -> str:
        payload = self._request_json(
            "GET",
            f"/repos/{ref.owner}/{ref.repo}/contents/{path}",
            query={"ref": ref.head_sha},
        )
        content = payload.get("content", "")
        encoding = payload.get("encoding")
        if encoding != "base64":
            raise GitHubApiError(f"Unsupported content encoding for {path}: {encoding}")
        return base64.b64decode(content).decode("utf-8")

    def create_review(self, ref: PullRequestRef, comments: list[ReviewComment], summary: str) -> None:
        payload: dict[str, object] = {
            "commit_id": ref.head_sha,
            "event": "COMMENT",
            "body": "Automated PR security review completed.",
            "comments": [self._comment_payload(comment) for comment in comments],
        }
        if summary:
            payload["body"] = summary
        self._request_json("POST", f"/repos/{ref.owner}/{ref.repo}/pulls/{ref.number}/reviews", body=payload)

    def upsert_summary_comment(self, ref: PullRequestRef, body: str) -> None:
        comments = self._request_json(
            "GET",
            f"/repos/{ref.owner}/{ref.repo}/issues/{ref.number}/comments",
            query={"per_page": 100},
        )
        full_body = f"{SUMMARY_MARKER}\n{body}"
        for comment in comments:
            if comment.get("user", {}).get("login") == "github-actions[bot]" and SUMMARY_MARKER in comment.get("body", ""):
                self._request_json(
                    "PATCH",
                    f"/repos/{ref.owner}/{ref.repo}/issues/comments/{comment['id']}",
                    body={"body": full_body},
                )
                return

        self._request_json(
            "POST",
            f"/repos/{ref.owner}/{ref.repo}/issues/{ref.number}/comments",
            body={"body": full_body},
        )

    def _comment_payload(self, comment: ReviewComment) -> dict[str, object]:
        payload: dict[str, object] = {
            "path": comment.path,
            "body": comment.body,
        }
        if comment.line is not None:
            payload["line"] = comment.line
            payload["side"] = comment.side or "RIGHT"
        elif comment.subject_type:
            payload["subject_type"] = comment.subject_type
        return payload

    def _request_json(
        self,
        method: str,
        path: str,
        query: dict[str, object] | None = None,
        body: dict[str, object] | None = None,
    ) -> object:
        url = f"{self.api_root}{path}"
        if query:
            url = f"{url}?{urlencode(query)}"

        request_body = None
        if body is not None:
            request_body = json.dumps(body).encode("utf-8")

        request = Request(
            url=url,
            method=method,
            data=request_body,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

        try:
            with urlopen(request) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:  # pragma: no cover - depends on live API
            details = exc.read().decode("utf-8", errors="replace")
            raise GitHubApiError(f"GitHub API request failed: {exc.code} {details}") from exc

