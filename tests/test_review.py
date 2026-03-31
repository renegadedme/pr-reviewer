from __future__ import annotations

import unittest

from pr_reviewer.models import Finding
from pr_reviewer.review import build_review_result, should_fail, summary_comment_body


class ReviewTests(unittest.TestCase):
    def test_file_level_comment_is_used_when_patch_has_no_anchor(self) -> None:
        finding = Finding(
            code="DF004",
            title="Missing USER instruction",
            severity="high",
            path="Dockerfile",
            line=10,
            message="The image may run as root.",
            recommendation="Set a non-root user.",
            source="dockerfile",
        )
        result = build_review_result(
            findings=[finding],
            patches={"Dockerfile": None},
            file_texts={"Dockerfile": "FROM python:3.12-slim"},
            provider=None,
        )
        comment = result.comments[0]
        self.assertIsNone(comment.line)
        self.assertEqual(comment.subject_type, "file")

    def test_fail_threshold(self) -> None:
        finding = Finding(
            code="DF004",
            title="Missing USER instruction",
            severity="high",
            path="Dockerfile",
            line=4,
            message="The image may run as root.",
            recommendation="Set a non-root user.",
            source="dockerfile",
        )
        result = build_review_result(
            findings=[finding],
            patches={"Dockerfile": "@@ -1 +1 @@\n+FROM python"},
            file_texts={"Dockerfile": "FROM python"},
            provider=None,
        )
        self.assertTrue(should_fail(result, "high"))
        self.assertIn("PR Security Review", summary_comment_body(result, "rule-only"))


if __name__ == "__main__":
    unittest.main()
