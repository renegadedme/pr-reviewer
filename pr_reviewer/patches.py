from __future__ import annotations

import re

HUNK_HEADER = re.compile(r"^@@ -(?P<old_start>\d+)(?:,\d+)? \+(?P<new_start>\d+)(?:,\d+)? @@")


def added_lines_from_patch(patch: str | None) -> set[int]:
    if not patch:
        return set()

    added_lines: set[int] = set()
    new_line = 0

    for raw_line in patch.splitlines():
        match = HUNK_HEADER.match(raw_line)
        if match:
            new_line = int(match.group("new_start"))
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added_lines.add(new_line)
            new_line += 1
            continue

        if raw_line.startswith("-") and not raw_line.startswith("---"):
            continue

        new_line += 1

    return added_lines


def first_anchor_line(patch: str | None) -> int | None:
    lines = sorted(added_lines_from_patch(patch))
    return lines[0] if lines else None


def resolve_inline_anchor(patch: str | None, preferred_line: int | None) -> int | None:
    added = sorted(added_lines_from_patch(patch))
    if not added:
        return None
    if preferred_line in added:
        return preferred_line
    if preferred_line is None:
        return added[0]
    for line in added:
        if line >= preferred_line:
            return line
    return added[-1]

