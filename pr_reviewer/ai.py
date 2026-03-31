from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.error import URLError
from urllib.request import Request, urlopen

from .models import AIExplanation, Finding


class AIProviderError(RuntimeError):
    """Raised when an AI provider cannot respond."""


class AIProvider:
    def explain_finding(self, finding: Finding, file_text: str) -> AIExplanation:
        raise NotImplementedError


@dataclass
class OpenAIProvider(AIProvider):
    api_key: str
    model: str

    def explain_finding(self, finding: Finding, file_text: str) -> AIExplanation:
        try:
            from openai import OpenAI
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise AIProviderError("The optional OpenAI dependency is not installed.") from exc

        client = OpenAI(api_key=self.api_key)
        response = client.responses.create(
            model=self.model,
            input=[
                {
                    "role": "system",
                    "content": (
                        "You review infrastructure security findings. "
                        "Write a brief explanation in plain English and then provide a diff-style fix suggestion. "
                        "Keep the answer compact and practical."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"Path: {finding.path}\n"
                        f"Finding: {finding.title}\n"
                        f"Severity: {finding.severity}\n"
                        f"Rule summary: {finding.message}\n"
                        f"Recommendation: {finding.recommendation}\n\n"
                        "Respond in JSON with keys summary and suggested_diff.\n\n"
                        f"File contents:\n{file_text}"
                    ),
                },
            ],
        )
        return _parse_ai_payload(response.output_text)


@dataclass
class OllamaProvider(AIProvider):
    base_url: str
    model: str

    def explain_finding(self, finding: Finding, file_text: str) -> AIExplanation:
        prompt = (
            "You review infrastructure security findings.\n"
            "Return JSON with keys summary and suggested_diff.\n"
            f"Path: {finding.path}\n"
            f"Finding: {finding.title}\n"
            f"Severity: {finding.severity}\n"
            f"Rule summary: {finding.message}\n"
            f"Recommendation: {finding.recommendation}\n\n"
            f"File contents:\n{file_text}"
        )
        request = Request(
            url=f"{self.base_url.rstrip('/')}/api/generate",
            method="POST",
            data=json.dumps(
                {
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.1},
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urlopen(request, timeout=30) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except URLError as exc:  # pragma: no cover - depends on local service
            raise AIProviderError(f"Could not reach Ollama at {self.base_url}.") from exc

        return _parse_ai_payload(payload.get("response", ""))


def build_provider(
    provider_name: str,
    openai_api_key: str | None,
    openai_model: str,
    ollama_url: str,
    ollama_model: str,
) -> AIProvider | None:
    if provider_name == "none":
        return None
    if provider_name == "openai":
        if not openai_api_key:
            return None
        return OpenAIProvider(api_key=openai_api_key, model=openai_model)
    if provider_name == "ollama":
        return OllamaProvider(base_url=ollama_url, model=ollama_model)
    if provider_name == "auto":
        if openai_api_key:
            return OpenAIProvider(api_key=openai_api_key, model=openai_model)
        return OllamaProvider(base_url=ollama_url, model=ollama_model)
    raise ValueError(f"Unsupported provider: {provider_name}")


def _parse_ai_payload(text: str) -> AIExplanation:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return AIExplanation(summary=text.strip(), suggested_diff="")

    summary = str(payload.get("summary", "")).strip()
    suggested_diff = str(payload.get("suggested_diff", "")).strip()
    return AIExplanation(summary=summary, suggested_diff=suggested_diff)

