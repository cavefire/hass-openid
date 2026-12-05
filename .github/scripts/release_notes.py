"""Write the release notes for the draft release.

Usage: release_notes.py <previous release tag or ""> <output file>

Lists the commits since the previous release (merge commits left out), grouped
by their conventional-commit type, each with its pull request and its author's
GitHub login. Needs GITHUB_REPOSITORY and, for logins and pull requests,
GH_TOKEN.

Also works out the version of the release: the version in manifest.json, or,
when that is released already, the next patch version. It is written to
GITHUB_OUTPUT as "version" (and printed).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

SECTIONS = [
    ("break", "💥 Breaking Changes"),
    ("fix", "🐛 Fixes"),
    ("feat", "✨ Features"),
    ("perf", "⚡ Improvements"),
    ("refactor", "♻️ Refactors"),
    ("chore", "🧹 Chores"),
    ("doc", "📚 Docs"),
    ("revert", "🌀 Reverts"),
    ("ci", "🛠️ CI"),
    ("test", "✅ Tests"),
]
OTHER = "➕ More"
SECURITY = "🔒 Security"
# GitHub's subject for the squash commit of a private security advisory fork.
ADVISORY_MERGE = "Merge commit from fork"

REPOSITORY = os.environ["GITHUB_REPOSITORY"]
TOKEN = os.environ.get("GH_TOKEN", "")


def github(path: str):
    """Return the JSON of a GitHub API GET, or None if it is unavailable."""
    request = urllib.request.Request(
        f"https://api.github.com/repos/{REPOSITORY}/{path}",
        headers={
            "Accept": "application/vnd.github+json",
            **({"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except (urllib.error.URLError, TimeoutError, ValueError) as err:
        print(f"GitHub API {path}: {err}", file=sys.stderr)
        return None


def commits(since: str) -> list[tuple[str, str, str]]:
    """Return (sha, subject, author name) of the non-merge commits since a tag."""
    revisions = f"{since}..HEAD" if since else "HEAD"
    log = subprocess.run(
        ["git", "log", "--no-merges", "--reverse", "--format=%H%x1f%s%x1f%an", revisions],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [tuple(line.split("\x1f", 2)) for line in log.splitlines() if line]


def section_for(subject: str) -> str:
    """Return the section header for a commit subject."""
    if subject == ADVISORY_MERGE:
        return SECURITY
    commit_type = re.split(r"[\s:(!]", subject, maxsplit=1)[0].lower()
    for prefix, header in SECTIONS:
        if prefix and commit_type.startswith(prefix):
            return header
    return OTHER


def entry(sha: str, subject: str, author: str) -> str:
    """Return the Markdown line for one commit."""
    if subject == ADVISORY_MERGE:
        subject = "security: fix from a private security advisory"
    details = github(f"commits/{sha}") or {}
    login = (details.get("author") or {}).get("login")
    by = f"@{login}" if login else author

    pulls = github(f"commits/{sha}/pulls") or []
    numbers = [p["number"] for p in pulls if p.get("merged_at")]
    if numbers and f"#{numbers[0]}" not in subject:
        subject += f" (#{numbers[0]})"

    kind, sep, text = subject.partition(" ")
    url = f"https://github.com/{REPOSITORY}/commit/{sha}"
    return f"- **{kind}**{sep}{text} by {by} in [`{sha[:7]}`]({url})"


MANIFEST = "custom_components/openid/manifest.json"


def next_version(tags: list[str], manifest_version: str) -> str:
    """Return the manifest's version, or the next patch version if it is released."""
    if manifest_version not in tags:
        return manifest_version
    major, minor, patch = (int(part) for part in manifest_version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def main() -> None:
    since, output = sys.argv[1], sys.argv[2]

    tags = subprocess.run(
        ["git", "tag", "--list"], capture_output=True, text=True, check=True
    ).stdout.split()
    with open(MANIFEST, encoding="utf-8") as file:
        manifest_version = json.load(file)["version"]
    version = next_version(tags, manifest_version)
    if version != manifest_version:
        print(f"::warning::{MANIFEST} says {manifest_version}, which is released already")
    print(f"Next version: {version}")
    if github_output := os.environ.get("GITHUB_OUTPUT"):
        with open(github_output, "a", encoding="utf-8") as file:
            file.write(f"version={version}\n")
    grouped: dict[str, list[str]] = {}
    for sha, subject, author in commits(since):
        grouped.setdefault(section_for(subject), []).append(entry(sha, subject, author))

    parts = []
    headers = [header for _, header in SECTIONS]
    for header in [headers[0], SECURITY, *headers[1:], OTHER]:
        if header in grouped:
            parts.append(f"### {header}\n\n" + "\n".join(grouped[header]))
    if since:
        parts.append(
            f"**Full Changelog**: https://github.com/{REPOSITORY}/compare/{since}...{version}"
        )

    with open(output, "w", encoding="utf-8") as file:
        file.write("\n\n".join(parts) + "\n")


if __name__ == "__main__":
    main()
