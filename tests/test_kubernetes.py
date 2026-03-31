from __future__ import annotations

import unittest
from pathlib import Path

from pr_reviewer.analyzers.kubernetes import analyze_kubernetes_file, looks_like_kubernetes_manifest


ROOT = Path(__file__).resolve().parents[1]


class KubernetesAnalyzerTests(unittest.TestCase):
    def test_manifest_detection(self) -> None:
        sample = (ROOT / "samples" / "deployment-bad.yaml").read_text(encoding="utf-8")
        self.assertTrue(looks_like_kubernetes_manifest("deployment.yaml", sample))
        self.assertFalse(looks_like_kubernetes_manifest("notes.txt", sample))

    def test_workload_findings(self) -> None:
        sample = (ROOT / "samples" / "deployment-bad.yaml").read_text(encoding="utf-8")
        findings = analyze_kubernetes_file(sample, "samples/deployment-bad.yaml")
        codes = {finding.code for finding in findings}
        self.assertTrue({"K801", "K806", "K808", "K809", "K810", "K811", "K813", "K805"}.issubset(codes))

    def test_rbac_findings(self) -> None:
        sample = (ROOT / "samples" / "clusterrole-bad.yaml").read_text(encoding="utf-8")
        findings = analyze_kubernetes_file(sample, "samples/clusterrole-bad.yaml")
        codes = [finding.code for finding in findings]
        self.assertIn("K814", codes)


if __name__ == "__main__":
    unittest.main()

