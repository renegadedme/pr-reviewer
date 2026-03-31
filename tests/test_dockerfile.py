from __future__ import annotations

import unittest
from pathlib import Path

from pr_reviewer.analyzers.dockerfile import analyze_dockerfile, looks_like_dockerfile


ROOT = Path(__file__).resolve().parents[1]


class DockerfileAnalyzerTests(unittest.TestCase):
    def test_path_detection(self) -> None:
        self.assertTrue(looks_like_dockerfile("Dockerfile"))
        self.assertTrue(looks_like_dockerfile("services/api/Dockerfile.prod"))
        self.assertFalse(looks_like_dockerfile("deployment.yaml"))

    def test_insecure_dockerfile_has_expected_findings(self) -> None:
        sample = (ROOT / "samples" / "Dockerfile.bad").read_text(encoding="utf-8")
        findings = analyze_dockerfile(sample, "samples/Dockerfile.bad")
        codes = {finding.code for finding in findings}
        self.assertTrue({"DF001", "DF003", "DF004", "DF006", "DF007", "DF008", "DF010"}.issubset(codes))


if __name__ == "__main__":
    unittest.main()

