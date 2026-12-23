#!/usr/bin/env python3
# Copyright Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT
"""Make a shallow clone hold the history a changed-mode scan compares.

`actions/checkout` fetches a pull request only as deep as its own commits,
which doesn't reach the commit it forked from once the base branch moves on.
Scanners that need that commit fetch the missing history from here.
"""

import logging
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)

# Successive `git fetch --deepen` amounts tried, in commits, before
# falling back to fetching the full history of the PR's base and head.
_DEEPEN_STEPS: tuple[int, ...] = (64, 256, 1024, 4096)


def run_git(checkout_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run git in `checkout_root`; callers check the return code."""
    return subprocess.run(
        ["git", *args],
        cwd=checkout_root,
        check=False,
        capture_output=True,
        text=True,
    )


def is_null_sha(sha: str) -> bool:
    """Return whether `sha` is the all-zero SHA of a newly created ref."""
    return bool(sha) and set(sha) == {"0"}


def has_commit(checkout_root: Path, sha: str) -> bool:
    """Return whether the clone holds the commit `sha`."""
    commit = f"{sha}^{{commit}}"
    return run_git(checkout_root, "rev-parse", "--verify", commit).returncode == 0


def fetch_commit(checkout_root: Path, sha: str) -> None:
    """Fetch `sha` without its history. Best-effort: a failure is logged."""
    fetch = run_git(checkout_root, "fetch", "--no-tags", "--depth=1", "origin", sha)
    if fetch.returncode != 0:
        log.warning(
            "git fetch of %s exited %d: %s",
            sha,
            fetch.returncode,
            fetch.stderr.strip() or "(no stderr)",
        )


def shallow_commits_in_range(checkout_root: Path, rev_range: str) -> set[str]:
    """Return the commits of `rev_range` that are shallow-clone boundaries.

    Raises :class:`RuntimeError` when git cannot list the range.
    """
    shallow_path = run_git(
        checkout_root, "rev-parse", "--path-format=absolute", "--git-path", "shallow"
    )
    if shallow_path.returncode != 0:
        raise RuntimeError(
            f"git rev-parse --git-path shallow failed: {shallow_path.stderr.strip()}"
        )
    shallow_file = Path(shallow_path.stdout.strip())
    if not shallow_file.is_file():
        return set()
    boundaries = set(shallow_file.read_text(encoding="utf-8").split())

    rev_list = run_git(checkout_root, "rev-list", rev_range)
    if rev_list.returncode != 0:
        raise RuntimeError(
            f"git rev-list {rev_range} failed: {rev_list.stderr.strip()}"
        )
    return boundaries.intersection(rev_list.stdout.split())


def _missing_range_history(checkout_root: Path, base_sha: str, head_sha: str) -> str:
    """Say why the clone cannot scope `base_sha..head_sha`, or return ''."""
    if run_git(checkout_root, "merge-base", base_sha, head_sha).returncode != 0:
        return "no common ancestor of the PR base and head is in the clone"
    boundaries = shallow_commits_in_range(checkout_root, f"{base_sha}..{head_sha}")
    if boundaries:
        return (
            f"commit(s) {', '.join(sorted(boundaries))} in the range have "
            "parents missing from the clone"
        )
    return ""


def ensure_pull_request_history(
    checkout_root: Path, base_sha: str, head_sha: str
) -> None:
    """Fetch history until the clone holds where a PR forked from its base.

    Afterwards the commit range `base_sha..head_sha` holds only the PR's
    commits, and `git diff base_sha...head_sha` only the PR's changes.

    Raises :class:`RuntimeError` when the base commit can't be fetched, or
    when the full history of both still has no usable common ancestor.
    """
    fetch_commit(checkout_root, base_sha)
    if not has_commit(checkout_root, base_sha):
        raise RuntimeError(
            f"PR base commit {base_sha} is not reachable in the local "
            "checkout (fetch failed and the commit isn't in the pack). "
            "Increase the checkout `fetch-depth` or ensure the base ref "
            "is fetchable."
        )

    fetches = [[f"--deepen={step}"] for step in _DEEPEN_STEPS] + [["--unshallow"]]
    for fetch_args in fetches:
        reason = _missing_range_history(checkout_root, base_sha, head_sha)
        if not reason:
            return
        log.info(
            "Range %s..%s is incomplete (%s); fetching more history (%s)",
            base_sha,
            head_sha,
            reason,
            " ".join(fetch_args),
        )
        fetch = run_git(
            checkout_root,
            "fetch",
            "--no-tags",
            *fetch_args,
            "origin",
            base_sha,
            head_sha,
        )
        if fetch.returncode != 0:
            log.warning(
                "git fetch %s exited %d: %s",
                " ".join(fetch_args),
                fetch.returncode,
                fetch.stderr.strip() or "(no stderr)",
            )
    reason = _missing_range_history(checkout_root, base_sha, head_sha)
    if reason:
        raise RuntimeError(
            f"Cannot scope the scan to {base_sha}..{head_sha} after fetching "
            f"the full history of the PR base and head: {reason}."
        )
