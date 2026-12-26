#!/usr/bin/env python3
"""A template release takes the FIRST version heading of CHANGELOG.md.

A new version written below a released one merges green and releases nothing. On a pull
request that changes the changelog, two rules hold:

1. the newest version is the first version heading;
2. each version the pull request adds is above every released tag.

`## Unreleased` and any other heading without a version are ignored, as the release job
ignores them. A pull request that leaves the changelog as it was is not judged.

Exit 0 clean, 1 a finding, 3 the check could not read what it needs (never a pass).
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

#: Reads its caller's changelog and API, no file of the repository that holds this source.
CI_INPUTS: tuple[str, ...] = ()
#: The release job's own pattern (`release.yml` of every template): what it takes, this judges.
HEADING = re.compile(r"^##\s+\[?v?(\d+(?:\.\d+){0,3})\]?(?:\s+[-–—]\s+\S.*)?\s*$", re.MULTILINE)
TAG = re.compile(r"v?(\d+(?:\.\d+){0,3})")
MAX_TAG_PAGES = 50


def key(version: str) -> tuple[int, ...]:
    parts = [int(p) for p in version.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def judge(head: str, base: str, tags: list[str]) -> list[str]:
    """One line per defect in the change from `base` to `head`."""
    versions = HEADING.findall(head)
    if not versions:
        return ["CHANGELOG.md has no version heading, so the release job has nothing to release"]
    out: list[str] = []
    newest = max(versions, key=key)
    if key(newest) != key(versions[0]):
        out.append(f"v{newest} is the newest version but v{versions[0]} is the first version heading: the "
                   f"release job would take v{versions[0]}. Move the v{newest} section to the top")
    released = [m.group(1) for m in map(TAG.fullmatch, tags) if m]
    if released:
        top = max(released, key=key)
        known = {key(v) for v in HEADING.findall(base)}
        for version in versions:
            if key(version) not in known and key(version) <= key(top):
                out.append(f"v{version} is new in this pull request but v{top} is already released: "
                           f"give it a version above v{top}")
    return out


def get(path: str, accept: str = "application/vnd.github+json") -> bytes | None:
    """One API read; None on a 404. A source that does not answer is retried, then raises."""
    url = os.environ.get("GITHUB_API_URL", "https://api.github.com") + path
    request = urllib.request.Request(url, headers={
        "Accept": accept, "Authorization": "Bearer " + os.environ["GH_TOKEN"],
        "User-Agent": "changelog-order"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if (exc.code < 500 and exc.code != 429) or attempt == 2:
                raise
        except OSError:
            if attempt == 2:
                raise
        time.sleep(2 * (attempt + 1))
    raise OSError("unreachable")


def base_text(repo: str, sha: str, path: str) -> str:
    """The changelog of the merge commit's first parent: the branch the pull request joins."""
    raw = get(f"/repos/{repo}/commits/{sha}")
    parents = json.loads(raw)["parents"] if raw else []
    if len(parents) != 2:
        raise ValueError(f"{sha} is not a pull request merge commit")
    query = urllib.parse.urlencode({"ref": parents[0]["sha"]})
    body = get(f"/repos/{repo}/contents/{urllib.parse.quote(path)}?{query}", "application/vnd.github.raw")
    return body.decode("utf-8") if body is not None else ""


def all_tags(repo: str) -> list[str]:
    names: list[str] = []
    for page in range(1, MAX_TAG_PAGES + 1):
        raw = get(f"/repos/{repo}/tags?per_page=100&page={page}")
        if raw is None:
            raise ValueError("the repository's tags are not readable")
        batch = json.loads(raw)
        names += [t["name"] for t in batch]
        if len(batch) < 100:
            return names
    raise ValueError("more tags than this check reads")


def main(argv: list[str]) -> int:
    path = argv[1] if len(argv) > 1 else "CHANGELOG.md"
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        print("changelog-order: judges a pull request's change; not applicable to this event")
        return 0
    if not Path(path).is_file():
        print(f"::error::changelog-order: {path} not found; the release job reads the version from it")
        return 1
    try:
        repo = os.environ["GITHUB_REPOSITORY"]
        head = Path(path).read_text(encoding="utf-8")
        base = base_text(repo, os.environ["GITHUB_SHA"], path)
        if head == base:
            print(f"changelog-order: {path} is unchanged; nothing to judge")
            return 0
        tags = all_tags(repo)
    except (OSError, ValueError, KeyError) as exc:
        print(f"::error::changelog-order: NOT-RUN, could not read the base or the tags ({exc})")
        return 3
    findings = judge(head, base, tags)
    for line in findings:
        print(f"::error file={path}::changelog-order: {line}")
    if not findings:
        print(f"changelog-order: ok, {len(tags)} tags read")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
