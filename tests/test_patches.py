from __future__ import annotations

import unittest

from pr_reviewer.patches import added_lines_from_patch, resolve_inline_anchor


PATCH = """@@ -1,3 +1,6 @@
+FROM python:3.12-slim
+RUN useradd -m appuser
+USER appuser
+CMD ["python", "app.py"]
-FROM python:latest
"""


class PatchTests(unittest.TestCase):
    def test_added_lines_are_parsed(self) -> None:
        self.assertEqual(added_lines_from_patch(PATCH), {1, 2, 3, 4})

    def test_anchor_prefers_requested_line(self) -> None:
        self.assertEqual(resolve_inline_anchor(PATCH, 3), 3)
        self.assertEqual(resolve_inline_anchor(PATCH, 10), 4)


if __name__ == "__main__":
    unittest.main()
