#!/usr/bin/env python3
# Copyright Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT
"""List the files the calling GitHub event changed.

Shared by the scanners whose `changed` mode works on a file list. Each
scanner filters the list to the files it audits, and widens to a full scan
when its own config is in it (see `scanner_config.find_config_change`).
"""

import logging
import subprocess
from collections.abc import Mapping
from pathlib import Path

from security_scanners.utils.git_history import (
    ensure_pull_request_history,
    fetch_commit,
    has_commit,
    is_null_sha,
    run_git,
)

log = logging.getLogger(__name__)


def _event_str(event: Mapping[str, object], *keys: str) -> str:
    """Return the nested string at `event[keys[0]][keys[1]]...`, or `""`."""
    current: object = event
    for key in keys:
        if not isinstance(current, Mapping):
            return ""
        current = current.get(key)
    return current if isinstance(current, str) else ""


def _head_and_parents(checkout_root: Path) -> list[str]:
    """Return the checked-out commit's SHA, then its parents' in order.

    Reads the commit object itself, which names every parent. `git rev-list`
    and `HEAD^1` leave out the ones a shallow clone doesn't hold.
    """
    head = run_git(checkout_root, "rev-parse", "--verify", "HEAD")
    commit = run_git(checkout_root, "cat-file", "commit", "HEAD")
    if head.returncode != 0 or commit.returncode != 0:
        return []
    # Headers, one per line, end at the first blank line.
    headers = commit.stdout.partition("\n\n")[0].splitlines()
    parents = [line.split()[1] for line in headers if line.startswith("parent ")]
    return [head.stdout.strip(), *parents]


def _pull_request_revisions(
    event: Mapping[str, object], checkout_root: Path
) -> str | None:
    """Return the `git diff` range holding a PR's own changes, or `None`.

    `actions/checkout` checks out a pull request as GitHub's merge commit,
    whose parents are the base branch tip and the PR head, in that order.
    Its diff against the first parent is what merging the PR changes:

        base branch   A --- B --- C
                       \\           \\
        PR              D --- E --- M   HEAD

        C..M  -> files changed by D and E
        C...E -> the same, but needs the fork point A
        C..E  -> also the files changed by B and C, which the PR lacks

    `C..M` is preferred because the shallow checkout already holds both
    commits, while A can be arbitrarily far back. When the PR head itself is
    checked out, or the clone lacks C, history is fetched until `C...E` works.

    Any other checkout returns `None`, because the PR's versions of the files
    are not on disk and a list of them would name the wrong content to scan.
    `pull_request_target`, which checks out the base branch, is one.
    """
    head_sha = _event_str(event, "pull_request", "head", "sha")
    if not head_sha:
        log.warning("PR event missing head SHA; using the full scan scope")
        return None

    commits = _head_and_parents(checkout_root)
    is_merge_commit = len(commits) == 3 and commits[2] == head_sha
    if is_merge_commit and has_commit(checkout_root, commits[1]):
        return f"{commits[1]}..{commits[0]}"
    if not is_merge_commit and commits[:1] != [head_sha]:
        log.warning(
            "The checkout is neither PR head %s nor its merge commit; "
            "using the full scan scope",
            head_sha,
        )
        return None

    base_sha = _event_str(event, "pull_request", "base", "sha")
    if not base_sha:
        log.warning("PR event missing base SHA; using the full scan scope")
        return None
    try:
        ensure_pull_request_history(checkout_root, base_sha, head_sha)
    except RuntimeError as exc:
        log.warning("%s Using the full scan scope", exc)
        return None
    return f"{base_sha}...{head_sha}"


def _push_revisions(event: Mapping[str, object], checkout_root: Path) -> str | None:
    """Return the `git diff` range of a push, or `None` for a new ref."""
    before = _event_str(event, "before")
    after = _event_str(event, "after")
    if not before or not after:
        log.warning("Push event missing before/after SHA; using the full scan scope")
        return None
    if is_null_sha(before):
        log.info("Push created a new ref; using the full scan scope")
        return None

    # `before` can be older than the shallow checkout reaches. If it stays
    # unreachable, the diff fails and the scan widens.
    fetch_commit(checkout_root, before)
    return f"{before}..{after}"


def list_changed_files(
    event_name: str, event: Mapping[str, object], checkout_root: Path
) -> list[str] | None:
    """Return the paths the event changed, or `None` to scan everything.

    Paths are relative to the root of the repository checked out at
    `checkout_root`, whichever directory git runs in. Deleted files are
    included: deleting a scanner's config hands the repository back to the
    default one, which is as much a config change as editing it. A renamed
    file is listed under both its old and new path for the same reason.
    Callers that open the files must skip the ones that no longer exist.

    `None` means the changes can't be determined: an event without a diff
    range (schedule, workflow_dispatch), a new ref, missing SHAs, a checkout
    that doesn't match the event, history that can't be fetched, or a failed
    `git diff`. The failure mode is scanning more than asked, never less.
    """
    if event_name in ("pull_request", "pull_request_target"):
        revisions = _pull_request_revisions(event, checkout_root)
    elif event_name == "push":
        revisions = _push_revisions(event, checkout_root)
    else:
        log.info(
            "Event '%s' has no diff range; using the full scan scope",
            event_name or "<unset>",
        )
        return None
    if revisions is None:
        return None

    # `--no-renames` reports a rename as a deletion plus an addition, so the
    # old path is listed too. `-z` prints paths verbatim and NUL-terminated;
    # without it git quotes and escapes unusual ones, e.g. `naïve.py` as
    # `"na\303\257ve.py"`. Paths are bytes to git, and `surrogateescape` lets
    # one that isn't valid UTF-8 still open the file it names.
    try:
        result = subprocess.run(
            [
                "git",
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--diff-filter=ACDMRT",
                revisions,
            ],
            cwd=checkout_root,
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
        )
    except subprocess.CalledProcessError as exc:
        log.warning(
            "git diff %s failed (rc=%s, stderr=%r); using the full scan scope",
            revisions,
            exc.returncode,
            exc.stderr.strip() if exc.stderr else "",
        )
        return None
    return [path for path in result.stdout.split("\0") if path]
