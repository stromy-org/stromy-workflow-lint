"""Each defect in a template changelog fails; a correct section and `Unreleased` pass."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
from pathlib import Path

CI_INPUTS = ("scripts/ci/public-workflow-lint/changelog-order/changelog_order.py",)
SOURCE = Path(__file__).resolve().parents[1] / "changelog-order/changelog_order.py"
spec = importlib.util.spec_from_file_location("changelog_order", SOURCE)
assert spec and spec.loader
co = importlib.util.module_from_spec(spec)
spec.loader.exec_module(co)

BASE = "# Changelog\n\n## v0.10.0 — 2026-01-02\n\n- b\n\n## v0.9.0 — 2026-01-01\n\n- a\n"
TAGS = ["v0.9.0", "v0.10.0", "ci-v99", "canary"]
NEW = "## v0.11.0 — 2026-01-03\n\n- c\n\n"


def with_section(before: str, section: str = NEW) -> str:
    assert before in BASE
    return BASE.replace(before, section + before, 1)


# Passing: a new version on top, alone or under an Unreleased heading; a note under Unreleased.
assert co.judge(with_section("## v0.10.0"), BASE, TAGS) == []
assert co.judge(with_section("## v0.10.0", "## Unreleased\n\n- d\n\n" + NEW), BASE, TAGS) == []
assert co.judge(with_section("## v0.10.0", "## Unreleased\n\n- d\n\n"), BASE, TAGS) == []
# Passing: an old version that was never tagged is not new in this change.
assert co.judge(with_section("## v0.10.0"), BASE, ["v0.10.0"]) == []

# The observed defect: the new version sits below a released one.
found = co.judge(with_section("## v0.9.0"), BASE, TAGS)
assert len(found) == 1 and "v0.11.0 is the newest version but v0.10.0 is the first" in found[0], found
# A new version at or below a released tag, wherever it is written.
found = co.judge(with_section("## v0.9.0", "## v0.9.5\n\n- c\n\n"), BASE, TAGS)
assert len(found) == 1 and "v0.9.5 is new" in found[0] and "above v0.10.0" in found[0], found
found = co.judge(with_section("## v0.10.0"), BASE, [*TAGS, "v0.11.0"])
assert len(found) == 1 and "v0.11.0 is already released" in found[0], found
# No version at all.
assert co.judge("# Changelog\n", BASE, TAGS)


def run(head: str, routes: dict[str, object]) -> tuple[int, str]:
    """`main` over a pull request, with the API replaced by `routes` (a missing route: no answer)."""
    def fake(path: str, accept: str = "") -> bytes | None:
        for prefix, value in routes.items():
            if path.startswith(prefix):
                return value.encode() if isinstance(value, str) else json.dumps(value).encode()
        raise OSError("no answer")

    real, co.get = co.get, fake
    out = io.StringIO()
    env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "m", "GH_TOKEN": "t"}
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(out):
            path = Path(scratch) / "CHANGELOG.md"
            path.write_text(head, encoding="utf-8")
            # The API path carries the file's name; the fake answers by prefix.
            code = co.main(["changelog_order.py", str(path)])
    finally:
        co.get = real
        for name, value in saved.items():
            os.environ.pop(name, None) if value is None else os.environ.update({name: value})
    return code, out.getvalue()


COMMIT = {"/repos/o/r/commits/m": {"parents": [{"sha": "b"}, {"sha": "h"}]}, "/repos/o/r/contents/": BASE}
FULL = {**COMMIT, "/repos/o/r/tags?per_page=100&page=1": [{"name": t} for t in TAGS]}
assert run(with_section("## v0.10.0"), FULL)[0] == 0
assert run(with_section("## v0.9.0"), FULL)[0] == 1
# An unchanged changelog reads no tags and is not judged; unreadable tags are never a pass.
code, text = run(BASE, COMMIT)
assert code == 0 and "unchanged" in text, text
code, text = run(with_section("## v0.10.0"), COMMIT)
assert code == 3 and "NOT-RUN" in text, text
