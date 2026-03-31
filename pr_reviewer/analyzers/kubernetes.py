from __future__ import annotations

from dataclasses import dataclass

import yaml

from ..models import Finding

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "DaemonSet",
    "StatefulSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
}


@dataclass(frozen=True)
class DocumentContext:
    start_line: int
    raw: str
    data: dict


def looks_like_kubernetes_manifest(path: str, text: str) -> bool:
    if not path.endswith((".yaml", ".yml")):
        return False

    for context in _load_documents(text):
        if isinstance(context.data, dict) and context.data.get("apiVersion") and context.data.get("kind"):
            return True
    return False


def analyze_kubernetes_file(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for context in _load_documents(text):
        data = context.data
        if not isinstance(data, dict):
            continue
        kind = data.get("kind")
        name = data.get("metadata", {}).get("name", "<unnamed>")
        resource = f"{kind}/{name}"

        if kind in WORKLOAD_KINDS:
            findings.extend(_check_workload(path, context, resource))
        if kind in {"Role", "ClusterRole"}:
            findings.extend(_check_rbac(path, context, resource))

    return sorted(findings, key=lambda item: ({"high": 0, "medium": 1, "low": 2}[item.severity], item.line or 0))


def _check_workload(path: str, context: DocumentContext, resource: str) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _pod_spec(context.data)
    if not isinstance(pod_spec, dict):
        return findings

    if pod_spec.get("hostNetwork") is True:
        findings.append(_finding(path, context, resource, "K801", "hostNetwork enabled", "high", "hostNetwork: true", "The workload enables hostNetwork, which weakens network isolation.", "Disable hostNetwork unless it is strictly necessary."))
    if pod_spec.get("hostPID") is True:
        findings.append(_finding(path, context, resource, "K802", "hostPID enabled", "high", "hostPID: true", "The workload shares the host PID namespace.", "Disable hostPID unless the workload truly needs host process visibility."))
    if pod_spec.get("hostIPC") is True:
        findings.append(_finding(path, context, resource, "K803", "hostIPC enabled", "high", "hostIPC: true", "The workload shares the host IPC namespace.", "Disable hostIPC unless it is strictly necessary."))
    if pod_spec.get("automountServiceAccountToken", True) is True:
        findings.append(_finding(path, context, resource, "K804", "Service account token is mounted by default", "medium", "automountServiceAccountToken", "The workload mounts a service account token unless the cluster default overrides it.", "Set automountServiceAccountToken: false unless the pod needs Kubernetes API access."))

    for volume in pod_spec.get("volumes", []) or []:
        if "hostPath" in volume:
            findings.append(
                _finding(
                    path,
                    context,
                    resource,
                    "K805",
                    "hostPath volume used",
                    "high",
                    f"name: {volume.get('name', 'hostpath')}",
                    "A hostPath volume gives the pod direct access to the host filesystem.",
                    "Avoid hostPath where possible or restrict it carefully.",
                )
            )

    all_containers = list(pod_spec.get("containers", []) or []) + list(pod_spec.get("initContainers", []) or [])
    for container in all_containers:
        findings.extend(_check_container(path, context, resource, container))

    return findings


def _check_container(path: str, context: DocumentContext, resource: str, container: dict) -> list[Finding]:
    findings: list[Finding] = []
    name = container.get("name", "<unnamed>")
    image = str(container.get("image", ""))
    security_context = container.get("securityContext") or {}

    if image.endswith(":latest"):
        findings.append(_finding(path, context, resource, "K806", f"Container {name} uses latest", "medium", image, f"The container `{name}` uses the `latest` tag.", "Pin the container image to a specific version or digest."))
    elif image and "@sha256:" not in image and ":" not in image.rsplit("/", 1)[-1]:
        findings.append(_finding(path, context, resource, "K807", f"Container {name} image is unpinned", "low", image, f"The container `{name}` image has no explicit tag or digest.", "Pin the image to a version tag or digest."))

    if security_context.get("privileged") is True:
        findings.append(_finding(path, context, resource, "K808", f"Container {name} is privileged", "high", "privileged: true", f"The container `{name}` runs in privileged mode.", "Remove privileged mode and grant only the capabilities you actually need."))
    if security_context.get("allowPrivilegeEscalation") is True:
        findings.append(_finding(path, context, resource, "K809", f"Container {name} allows privilege escalation", "high", "allowPrivilegeEscalation: true", f"The container `{name}` can escalate privileges.", "Set allowPrivilegeEscalation: false."))
    if security_context.get("runAsNonRoot") is not True:
        findings.append(_finding(path, context, resource, "K810", f"Container {name} may run as root", "high", "runAsNonRoot", f"The container `{name}` does not explicitly enforce non-root execution.", "Set runAsNonRoot: true and use a non-root image user."))
    if security_context.get("readOnlyRootFilesystem") is not True:
        findings.append(_finding(path, context, resource, "K811", f"Container {name} has writable root filesystem", "medium", "readOnlyRootFilesystem", f"The container `{name}` keeps a writable root filesystem.", "Set readOnlyRootFilesystem: true when the workload does not need to write to /."))

    capabilities = (security_context.get("capabilities") or {}).get("add") or []
    if any(capability in {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"} for capability in capabilities):
        findings.append(_finding(path, context, resource, "K812", f"Container {name} adds risky Linux capabilities", "high", "capabilities:", f"The container `{name}` adds high-risk Linux capabilities.", "Drop unnecessary capabilities and prefer the default set."))

    resources = container.get("resources") or {}
    limits = resources.get("limits") or {}
    if "cpu" not in limits or "memory" not in limits:
        findings.append(_finding(path, context, resource, "K813", f"Container {name} is missing resource limits", "medium", "resources:", f"The container `{name}` does not declare both CPU and memory limits.", "Add CPU and memory limits to reduce noisy-neighbor and denial-of-service risk."))

    return findings


def _check_rbac(path: str, context: DocumentContext, resource: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule in context.data.get("rules", []) or []:
        values = list(rule.get("verbs", []) or []) + list(rule.get("resources", []) or []) + list(rule.get("apiGroups", []) or [])
        if "*" in values:
            findings.append(
                _finding(
                    path,
                    context,
                    resource,
                    "K814",
                    "RBAC rule uses wildcard permissions",
                    "high",
                    "verbs:",
                    "The RBAC manifest grants wildcard permissions across verbs, resources, or API groups.",
                    "Replace wildcards with the smallest set of verbs, resources, and API groups you need.",
                )
            )
            break
    return findings


def _pod_spec(data: dict) -> dict | None:
    kind = data.get("kind")
    if kind == "Pod":
        return data.get("spec")

    spec = data.get("spec") or {}
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def _load_documents(text: str) -> list[DocumentContext]:
    contexts: list[DocumentContext] = []
    current_lines: list[str] = []
    start_line = 1

    for index, raw_line in enumerate(text.splitlines(), start=1):
        if raw_line.strip() == "---":
            if current_lines:
                contexts.extend(_build_document(current_lines, start_line))
            current_lines = []
            start_line = index + 1
            continue
        current_lines.append(raw_line)

    if current_lines:
        contexts.extend(_build_document(current_lines, start_line))

    return contexts


def _build_document(lines: list[str], start_line: int) -> list[DocumentContext]:
    raw = "\n".join(lines).strip()
    if not raw:
        return []
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError:
        return []
    return [DocumentContext(start_line=start_line, raw=raw, data=data)]


def _finding(
    path: str,
    context: DocumentContext,
    resource: str,
    code: str,
    title: str,
    severity: str,
    needle: str,
    message: str,
    recommendation: str,
) -> Finding:
    return Finding(
        code=code,
        title=title,
        severity=severity,  # type: ignore[arg-type]
        path=path,
        line=_find_line(context, needle),
        message=message,
        recommendation=recommendation,
        source="rbac" if code == "K814" else "kubernetes",
        resource=resource,
    )


def _find_line(context: DocumentContext, needle: str) -> int | None:
    for offset, raw_line in enumerate(context.raw.splitlines(), start=0):
        if needle in raw_line:
            return context.start_line + offset
    metadata_name = context.data.get("metadata", {}).get("name")
    if metadata_name:
        for offset, raw_line in enumerate(context.raw.splitlines(), start=0):
            if f"name: {metadata_name}" in raw_line:
                return context.start_line + offset
    return context.start_line

