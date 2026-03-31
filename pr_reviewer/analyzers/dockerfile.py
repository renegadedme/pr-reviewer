from __future__ import annotations

import re

from ..models import Finding

SECRET_PATTERN = re.compile(r"(secret|token|password|passwd|api[_-]?key|access[_-]?key)", re.IGNORECASE)


def looks_like_dockerfile(path: str) -> bool:
    lowered = path.lower()
    return lowered.endswith("dockerfile") or lowered.endswith(".dockerfile") or "/dockerfile" in lowered


def analyze_dockerfile(text: str, path: str) -> list[Finding]:
    instructions = _parse_dockerfile(text)
    findings: list[Finding] = []
    findings.extend(_check_base_images(path, instructions))
    findings.extend(_check_add(path, instructions))
    findings.extend(_check_user(path, instructions))
    findings.extend(_check_secrets(path, instructions))
    findings.extend(_check_packages(path, instructions))
    findings.extend(_check_remote_scripts(path, instructions))
    return sorted(findings, key=lambda item: ({"high": 0, "medium": 1, "low": 2}[item.severity], item.line or 0))


def _parse_dockerfile(text: str) -> list[tuple[int, str, str]]:
    instructions: list[tuple[int, str, str]] = []
    buffer: list[str] = []
    start_line = 1

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            buffer.append(raw_line.rstrip())
            start_line = line_number
        else:
            buffer.append(raw_line.rstrip())

        if stripped.endswith("\\"):
            continue

        merged = "\n".join(buffer).strip()
        parts = merged.split(None, 1)
        keyword = parts[0].upper()
        value = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((start_line, keyword, value))
        buffer = []

    if buffer:
        merged = "\n".join(buffer).strip()
        parts = merged.split(None, 1)
        keyword = parts[0].upper()
        value = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((start_line, keyword, value))

    return instructions


def _check_base_images(path: str, instructions: list[tuple[int, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for line, keyword, value in instructions:
        if keyword != "FROM":
            continue
        image = _extract_image(value)
        if not image:
            continue
        if image.endswith(":latest"):
            findings.append(
                Finding(
                    code="DF001",
                    title="Base image uses latest",
                    severity="medium",
                    path=path,
                    line=line,
                    message=f"The base image `{image}` is not pinned to a stable version.",
                    recommendation="Pin the image to a specific version or digest.",
                    source="dockerfile",
                )
            )
        elif "@sha256:" not in image and ":" not in image.rsplit("/", 1)[-1]:
            findings.append(
                Finding(
                    code="DF002",
                    title="Base image is unpinned",
                    severity="low",
                    path=path,
                    line=line,
                    message=f"The base image `{image}` has no explicit tag or digest.",
                    recommendation="Use a version tag or immutable digest.",
                    source="dockerfile",
                )
            )
    return findings


def _check_add(path: str, instructions: list[tuple[int, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for line, keyword, _ in instructions:
        if keyword == "ADD":
            findings.append(
                Finding(
                    code="DF003",
                    title="ADD used instead of COPY",
                    severity="medium",
                    path=path,
                    line=line,
                    message="ADD has implicit behavior that makes Dockerfiles harder to reason about.",
                    recommendation="Prefer COPY unless you explicitly need ADD semantics.",
                    source="dockerfile",
                )
            )
    return findings


def _check_user(path: str, instructions: list[tuple[int, str, str]]) -> list[Finding]:
    user_lines = [(line, value) for line, keyword, value in instructions if keyword == "USER"]
    if not user_lines:
        fallback_line = instructions[-1][0] if instructions else 1
        return [
            Finding(
                code="DF004",
                title="Missing USER instruction",
                severity="high",
                path=path,
                line=fallback_line,
                message="The final runtime user is not set, so the image may run as root.",
                recommendation="Create and switch to a non-root user before the final runtime step.",
                source="dockerfile",
            )
        ]

    line, value = user_lines[-1]
    normalized = value.strip().split()[0].lower()
    if normalized in {"root", "0", "0:0"}:
        return [
            Finding(
                code="DF005",
                title="Container runs as root",
                severity="high",
                path=path,
                line=line,
                message="The final USER instruction resolves to root.",
                recommendation="Switch to an unprivileged runtime user.",
                source="dockerfile",
            )
        ]
    return []


def _check_secrets(path: str, instructions: list[tuple[int, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for line, keyword, value in instructions:
        if keyword not in {"ENV", "ARG"}:
            continue
        name = value.split("=", 1)[0].split()[0]
        if SECRET_PATTERN.search(name):
            findings.append(
                Finding(
                    code="DF006",
                    title="Sensitive value may be baked into the image",
                    severity="high",
                    path=path,
                    line=line,
                    message=f"The variable `{name}` looks like a secret and is declared in the Dockerfile.",
                    recommendation="Inject secrets at runtime or use build-time secret mounts.",
                    source="dockerfile",
                )
            )
    return findings


def _check_packages(path: str, instructions: list[tuple[int, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for line, keyword, value in instructions:
        if keyword != "RUN":
            continue
        lowered = value.lower()
        if "apt-get install" in lowered or "apt install" in lowered:
            if "--no-install-recommends" not in lowered:
                findings.append(
                    Finding(
                        code="DF007",
                        title="APT install includes recommended packages",
                        severity="medium",
                        path=path,
                        line=line,
                        message="The image may install packages it does not need.",
                        recommendation="Add --no-install-recommends to reduce image size and attack surface.",
                        source="dockerfile",
                    )
                )
            if "rm -rf /var/lib/apt/lists" not in lowered:
                findings.append(
                    Finding(
                        code="DF008",
                        title="APT package metadata is left behind",
                        severity="low",
                        path=path,
                        line=line,
                        message="The image keeps package index data in the final layer.",
                        recommendation="Remove /var/lib/apt/lists/* in the same RUN step.",
                        source="dockerfile",
                    )
                )
        if "apk add" in lowered and "--no-cache" not in lowered:
            findings.append(
                Finding(
                    code="DF009",
                    title="APK add runs without --no-cache",
                    severity="medium",
                    path=path,
                    line=line,
                    message="The image may keep APK cache data.",
                    recommendation="Use apk add --no-cache.",
                    source="dockerfile",
                )
            )
    return findings


def _check_remote_scripts(path: str, instructions: list[tuple[int, str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    pattern = re.compile(r"(curl|wget).*(\||>)\s*(sh|bash)", re.IGNORECASE)
    for line, keyword, value in instructions:
        if keyword == "RUN" and pattern.search(value):
            findings.append(
                Finding(
                    code="DF010",
                    title="Remote script piped into a shell",
                    severity="high",
                    path=path,
                    line=line,
                    message="The Dockerfile downloads and executes a remote script without verification.",
                    recommendation="Fetch the artifact separately, verify it, and execute a trusted local file.",
                    source="dockerfile",
                )
            )
    return findings


def _extract_image(value: str) -> str:
    tokens = value.split()
    index = 0
    while index < len(tokens) and tokens[index].startswith("--"):
        index += 1
    return tokens[index] if index < len(tokens) else ""

