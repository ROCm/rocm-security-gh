# Copyright Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT

import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from security_scanners.github_actions import bandit, trivy, zizmor
from security_scanners.utils.changed_files import list_changed_files

_CONFIG_DIR = ".github/scan_tools_configs"


@dataclass(frozen=True)
class _Scanner:
    """A scanner's changed-file filter, with one file it audits."""

    name: str
    determine_changed: Callable[..., list[Path] | None]
    audited_file: str
    config: str


_SCANNERS: tuple[_Scanner, ...] = (
    _Scanner(
        name="zizmor",
        determine_changed=zizmor._determine_changed_audited_files,
        audited_file=".github/workflows/pr.yml",
        config=f"{_CONFIG_DIR}/zizmor.yml",
    ),
    _Scanner(
        name="bandit",
        determine_changed=bandit._determine_changed_python_files,
        audited_file="tools/pr.py",
        config=f"{_CONFIG_DIR}/bandit.yml",
    ),
    _Scanner(
        name="trivy",
        determine_changed=trivy._determine_changed_audited_files,
        audited_file="pr/requirements.txt",
        config=f"{_CONFIG_DIR}/trivy.yml",
    ),
)


class _GitRepoTestCase(unittest.TestCase):
    """Provides an `upstream` repository and an empty `clone` directory."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.upstream = Path(tmp.name) / "upstream"
        self.clone = Path(tmp.name) / "clone"
        self.upstream.mkdir()
        self.clone.mkdir()
        self.git(self.upstream, "init", "-q", "-b", "develop")
        self.git(self.upstream, "config", "uploadpack.allowAnySHA1InWant", "true")

    @staticmethod
    def git(cwd: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def commit(self, *paths: str, delete: tuple[str, ...] = ()) -> str:
        """Commit new content for `paths` upstream and return the SHA."""
        for path in paths:
            target = self.upstream / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as stream:
                stream.write("# content\n")
        for path in delete:
            (self.upstream / path).unlink()
        self.git(self.upstream, "add", "-A")
        self.git(self.upstream, "commit", "-q", "-m", "change")
        return self.git(self.upstream, "rev-parse", "HEAD")

    def checkout_shallow(self, sha: str, depth: int) -> None:
        self.git(self.clone, "init", "-q")
        self.git(self.clone, "remote", "add", "origin", self.upstream.as_uri())
        self.git(
            self.clone, "fetch", "-q", "--no-tags", f"--depth={depth}", "origin", sha
        )
        self.git(self.clone, "checkout", "-q", sha)


class PullRequestBehindItsBaseTest(_GitRepoTestCase):
    """A PR whose base branch has moved on since the PR forked from it.

    The checkout is what `actions/checkout` produces for `pull_request`: the
    merge commit, fetched `commits + 2` deep. After the fork, the base branch
    edits a workflow, a script and a manifest, and adds every scanner config.
    """

    _BASE_FILES = (".github/workflows/base.yml", "tools/base.py", "requirements.txt")
    _UNTOUCHED_BY_BASE = "docs/old.md"
    _CONFIGS = tuple(scanner.config for scanner in _SCANNERS)

    def _open_pull_request(
        self,
        *paths: str,
        delete: tuple[str, ...] = (),
        configs_predate_fork: bool = False,
    ) -> dict[str, object]:
        """Check out a one-commit PR's merge commit and return its event."""
        self.commit(*self._BASE_FILES, self._UNTOUCHED_BY_BASE)
        if configs_predate_fork:
            self.commit(*self._CONFIGS)
        self.git(self.upstream, "checkout", "-q", "-b", "pr")
        head = self.commit(*paths, delete=delete)

        self.git(self.upstream, "checkout", "-q", "develop")
        if not configs_predate_fork:
            self.commit(*self._CONFIGS)
        for _ in range(5):
            base = self.commit(*self._BASE_FILES)
        self.git(self.upstream, "merge", "-q", "--no-ff", "-m", "merge", "pr")
        self.checkout_shallow(self.git(self.upstream, "rev-parse", "HEAD"), depth=1 + 2)
        return {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}

    def _determine(
        self, scanner: _Scanner, event: dict[str, object]
    ) -> list[Path] | None:
        return scanner.determine_changed(
            event_name="pull_request",
            event=event,
            scan_path=self.clone,
            checkout_root=self.clone,
            config_paths=(scanner.config,),
        )

    def test_the_checkout_has_no_merge_base(self):
        # The precondition that rules out a three-dot diff.
        self._open_pull_request("README.md")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git(self.clone, "merge-base", "HEAD^1", "HEAD^2")

    def test_lists_only_the_files_the_pull_request_changes(self):
        event = self._open_pull_request("README.md", "src/main.cpp")
        self.assertEqual(
            list_changed_files("pull_request", event, self.clone),
            ["README.md", "src/main.cpp"],
        )

    def test_lists_files_the_pull_request_deletes(self):
        event = self._open_pull_request(delete=(self._UNTOUCHED_BY_BASE,))
        self.assertEqual(
            list_changed_files("pull_request", event, self.clone),
            [self._UNTOUCHED_BY_BASE],
        )

    def test_base_branch_changes_do_not_reach_the_scanners(self):
        event = self._open_pull_request("src/main.cpp")
        for scanner in _SCANNERS:
            with self.subTest(scanner=scanner.name):
                self.assertEqual(self._determine(scanner, event), [])

    def test_scanners_get_the_audited_files_the_pull_request_changes(self):
        event = self._open_pull_request(*(s.audited_file for s in _SCANNERS))
        for scanner in _SCANNERS:
            with self.subTest(scanner=scanner.name):
                self.assertEqual(
                    self._determine(scanner, event),
                    [self.clone / scanner.audited_file],
                )

    def test_a_config_the_pull_request_edits_widens_the_scan(self):
        event = self._open_pull_request(*self._CONFIGS, configs_predate_fork=True)
        for scanner in _SCANNERS:
            with self.subTest(scanner=scanner.name):
                self.assertIsNone(self._determine(scanner, event))

    def test_a_config_the_pull_request_deletes_widens_the_scan(self):
        event = self._open_pull_request(delete=self._CONFIGS, configs_predate_fork=True)
        for scanner in _SCANNERS:
            with self.subTest(scanner=scanner.name):
                self.assertIsNone(self._determine(scanner, event))

    def test_a_config_the_pull_request_renames_widens_the_scan(self):
        # `commit` gives every new file the same content, so git's rename
        # detection pairs each deleted config with an added file.
        retired = tuple(f"retired/{scanner.name}.txt" for scanner in _SCANNERS)
        event = self._open_pull_request(
            *retired, delete=self._CONFIGS, configs_predate_fork=True
        )
        for scanner in _SCANNERS:
            with self.subTest(scanner=scanner.name):
                self.assertIsNone(self._determine(scanner, event))

    def test_lists_unusual_file_names_verbatim(self):
        # Git quotes the first name by default, the next two whatever
        # `core.quotePath` says. The last one isn't valid UTF-8.
        names = (
            "tools/naïve.py",
            'tools/double"quote.py',
            "tools/new\nline.py",
            os.fsdecode(b"tools/caf\xe9.py"),
        )
        event = self._open_pull_request(*names)
        changed = list_changed_files("pull_request", event, self.clone)
        self.assertCountEqual(changed or [], names)
        for name in names:
            with self.subTest(name=ascii(name)):
                self.assertTrue((self.clone / name).is_file())


class UnusualPullRequestCheckoutTest(_GitRepoTestCase):
    """Checkouts other than a merge commit with both parents present.

    The base branch moves on after the fork, further than the clone reaches.
    """

    def setUp(self):
        super().setUp()
        for _ in range(3):
            self.commit("README.md")
        self.git(self.upstream, "checkout", "-q", "-b", "pr")
        self.head = self.commit("src/main.cpp")
        self.git(self.upstream, "checkout", "-q", "develop")
        for _ in range(5):
            self.base = self.commit("tools/base.py")
        self.git(self.upstream, "merge", "-q", "--no-ff", "-m", "merge", "pr")
        self.merge = self.git(self.upstream, "rev-parse", "HEAD")
        self.event: dict[str, object] = {
            "pull_request": {"base": {"sha": self.base}, "head": {"sha": self.head}}
        }

    def _changed(self, event_name: str = "pull_request") -> list[str] | None:
        return list_changed_files(event_name, self.event, self.clone)

    def test_pull_request_head_checkout_deepens_to_the_fork_point(self):
        self.checkout_shallow(self.head, depth=1)
        self.assertEqual(self._changed(), ["src/main.cpp"])

    def test_merge_commit_without_its_parents_deepens_to_the_fork_point(self):
        self.checkout_shallow(self.merge, depth=1)
        self.assertEqual(self._changed(), ["src/main.cpp"])

    def test_merge_commit_with_its_parents_fetches_nothing(self):
        self.checkout_shallow(self.merge, depth=3)
        self.git(self.clone, "remote", "remove", "origin")
        self.assertEqual(self._changed(), ["src/main.cpp"])

    def test_deepening_falls_back_to_the_full_history(self):
        self.checkout_shallow(self.head, depth=1)
        with mock.patch("security_scanners.utils.git_history._DEEPEN_STEPS", (1,)):
            self.assertEqual(self._changed(), ["src/main.cpp"])

    def test_unfetchable_history_widens(self):
        self.checkout_shallow(self.head, depth=1)
        self.git(self.clone, "remote", "remove", "origin")
        self.assertIsNone(self._changed())

    def test_base_branch_checkout_widens(self):
        self.checkout_shallow(self.base, depth=3)
        self.assertIsNone(self._changed("pull_request_target"))

    def test_merge_commit_of_another_pull_request_widens(self):
        self.checkout_shallow(self.merge, depth=3)
        self.event = {
            "pull_request": {"base": {"sha": self.base}, "head": {"sha": self.base}}
        }
        self.assertIsNone(self._changed())

    def test_missing_shas_widen(self):
        self.checkout_shallow(self.head, depth=1)
        for pull_request in ({}, {"head": {"sha": self.head}}):
            with self.subTest(pull_request=pull_request):
                self.event = {"pull_request": pull_request}
                self.assertIsNone(self._changed())

    def test_directory_that_is_not_a_repository_widens(self):
        self.assertIsNone(self._changed())


class PushTest(_GitRepoTestCase):
    """A push compares the ref's previous tip with its new one."""

    def test_lists_every_pushed_commit_beyond_the_shallow_checkout(self):
        before = self.commit("README.md")
        self.commit("first.py")
        self.commit("second.py")
        after = self.commit("third.py")
        self.checkout_shallow(after, depth=1)
        self.assertEqual(
            list_changed_files("push", {"before": before, "after": after}, self.clone),
            ["first.py", "second.py", "third.py"],
        )

    def test_unreachable_previous_tip_widens(self):
        after = self.commit("README.md")
        self.checkout_shallow(after, depth=1)
        event = {"before": "1" * 40, "after": after}
        self.assertIsNone(list_changed_files("push", event, self.clone))

    def test_new_ref_widens(self):
        event = {"before": "0" * 40, "after": "1" * 40}
        self.assertIsNone(list_changed_files("push", event, self.clone))

    def test_missing_shas_widen(self):
        self.assertIsNone(list_changed_files("push", {}, self.clone))


class EventWithoutDiffRangeTest(unittest.TestCase):
    def test_widens(self):
        for event_name in ("workflow_dispatch", "schedule", ""):
            with self.subTest(event_name=event_name):
                self.assertIsNone(list_changed_files(event_name, {}, Path(".")))


if __name__ == "__main__":
    unittest.main()
