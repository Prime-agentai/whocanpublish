"""A tiny fake GitHub: build the REST responses a scenario needs, nothing else.

Endpoints that a scenario does not set answer 404 (ReplaySource's default),
which is what GitHub answers for "no such thing".
"""

from __future__ import annotations

from typing import Any

import pytest

from whocanpublish.source import ReplaySource

REPO = "acme/widget"

PYPI_OIDC = """
name: release
on:
  push:
    tags: ["v*"]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python -m build
  publish:
    needs: build
    runs-on: ubuntu-latest
    environment:
      name: pypi
      url: https://pypi.org/p/widget
    permissions:
      id-token: write
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""


class FakeGitHub:
    def __init__(self, repo: str = REPO, viewer: str = "admin", default_branch: str = "main"):
        self.repo = repo
        self.data: dict[str, Any] = {}
        perms = {"admin": viewer == "admin", "maintain": viewer in ("admin", "maintain"),
                 "push": viewer in ("admin", "maintain", "write"), "pull": True}
        self.set(f"repos/{repo}", {"default_branch": default_branch, "permissions": perms})
        self.environments: list[dict[str, Any]] = []
        self.rulesets: list[dict[str, Any]] = []
        self.workflows: dict[str, str] = {}
        self._env_status = 200
        self._ruleset_status = 200
        self.repo_secrets: list[str] | None = None

    def set(self, path: str, body: Any, status: int = 200, raw: bool = False) -> "FakeGitHub":
        self.data[f"{'RAW' if raw else 'GET'} {path}"] = {"status": status, "body": body}
        return self

    def workflow(self, name: str, text: str) -> "FakeGitHub":
        self.workflows[name] = text
        return self

    def environment(
        self,
        name: str,
        *,
        reviewers: list[str] | None = None,
        teams: list[str] | None = None,
        prevent_self_review: bool = False,
        can_admins_bypass: bool = True,
        policy: str = "any",  # any | protected | custom
        ref_policies: list[tuple[str, str]] | None = None,  # (name, "branch"|"tag")
        apps: list[str] | None = None,
        secrets: list[str] | None = None,  # None = 403
        wait_timer: int = 0,
    ) -> "FakeGitHub":
        rules: list[dict[str, Any]] = []
        if reviewers or teams:
            entries = [{"type": "User", "reviewer": {"login": r}} for r in reviewers or []]
            entries += [{"type": "Team", "reviewer": {"slug": t}} for t in teams or []]
            rules.append({"type": "required_reviewers", "prevent_self_review": prevent_self_review, "reviewers": entries})
        if wait_timer:
            rules.append({"type": "wait_timer", "wait_timer": wait_timer})
        if policy != "any":
            rules.append({"type": "branch_policy"})
        dbp = None if policy == "any" else {"protected_branches": policy == "protected", "custom_branch_policies": policy == "custom"}
        self.environments.append({"name": name, "can_admins_bypass": can_admins_bypass,
                                  "protection_rules": rules, "deployment_branch_policy": dbp})
        base = f"repos/{self.repo}/environments/{name}"
        if policy == "custom":
            self.set(f"{base}/deployment-branch-policies?per_page=100",
                     {"branch_policies": [{"name": n, "type": t} for n, t in ref_policies or []]})
        self.set(f"{base}/deployment_protection_rules",
                 {"custom_deployment_protection_rules": [{"enabled": True, "app": {"slug": a}} for a in apps or []]})
        if secrets is None:
            self.set(f"{base}/secrets?per_page=100", {"message": "Resource not accessible"}, 403)
        else:
            self.set(f"{base}/secrets?per_page=100", {"secrets": [{"name": s} for s in secrets]})
        return self

    def ruleset(
        self,
        name: str,
        target: str,
        include: list[str],
        rules: list[dict[str, Any]],
        bypass: list[dict[str, Any]] | None = None,  # None = unreadable
        enforcement: str = "active",
    ) -> "FakeGitHub":
        rid = 1000 + len(self.rulesets)
        self.rulesets.append({"id": rid, "name": name})
        self.set(f"repos/{self.repo}/rulesets/{rid}", {
            "id": rid, "name": name, "target": target, "enforcement": enforcement,
            "conditions": {"ref_name": {"include": include, "exclude": []}},
            "rules": rules, "bypass_actors": bypass,
        })
        return self

    def deny_environments(self) -> "FakeGitHub":
        self._env_status = 403
        return self

    def deny_rulesets(self) -> "FakeGitHub":
        self._ruleset_status = 403
        return self

    def source(self) -> ReplaySource:
        r = self.repo
        if self._env_status == 200:
            self.set(f"repos/{r}/environments?per_page=100", {"total_count": len(self.environments), "environments": self.environments})
        else:
            self.set(f"repos/{r}/environments?per_page=100", {"message": "nope"}, self._env_status)
        if self._ruleset_status == 200:
            self.set(f"repos/{r}/rulesets?per_page=100&includes_parents=true", self.rulesets)
        else:
            self.set(f"repos/{r}/rulesets?per_page=100&includes_parents=true", {"message": "nope"}, self._ruleset_status)
        if self.repo_secrets is None:
            self.set(f"repos/{r}/actions/secrets?per_page=100", {"message": "Resource not accessible"}, 403)
        else:
            self.set(f"repos/{r}/actions/secrets?per_page=100", {"secrets": [{"name": s} for s in self.repo_secrets]})
        listing = [{"name": n, "path": f".github/workflows/{n}", "type": "file"} for n in sorted(self.workflows)]
        if listing:
            self.set(f"repos/{r}/contents/.github/workflows?ref=main", listing)
        for n, text in self.workflows.items():
            self.set(f"repos/{r}/contents/.github/workflows/{n}?ref=main", text, raw=True)
        return ReplaySource.from_data(dict(self.data))


def hardened(gh: FakeGitHub) -> FakeGitHub:
    """The configuration the README recommends: should be blocked for both threats."""
    gh.environment("pypi", reviewers=["alice", "bob"], prevent_self_review=True, can_admins_bypass=False,
                   policy="custom", ref_policies=[("v*", "tag")], secrets=[])
    gh.ruleset("release tags", "tag", ["refs/tags/v*"], [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}], bypass=[])
    return gh


@pytest.fixture
def gh() -> FakeGitHub:
    return FakeGitHub()
