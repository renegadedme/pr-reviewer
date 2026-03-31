from .dockerfile import analyze_dockerfile, looks_like_dockerfile
from .kubernetes import analyze_kubernetes_file, looks_like_kubernetes_manifest

__all__ = [
    "analyze_dockerfile",
    "analyze_kubernetes_file",
    "looks_like_dockerfile",
    "looks_like_kubernetes_manifest",
]

