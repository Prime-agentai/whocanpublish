from __future__ import annotations

import pytest

from conftest import FakeGitHub
from whocanpublish.settings import RepoNotFound, branch_protection, fetch, ref_matches, sample_ref_name


@pytest.mark.parametrize("ref,include,exclude,ok", [
    ("refs/heads/main", ["~DEFAULT_BRANCH"], [], True),
    ("refs/heads/dev", ["~DEFAULT_BRANCH"], [], False),
    ("refs/tags/v1.2.3", ["~ALL"], [], True),
    ("refs/tags/v1.2.3", ["refs/tags/v*"], [], True),
    ("refs/tags/v1/rc", ["refs/tags/v*"], [], False),
    ("refs/tags/v1/rc", ["refs/tags/v**"], [], True),
    ("refs/tags/v1", ["refs/tags/v*"], ["refs/tags/v1"], False),
    ("refs/heads/release/1.0", ["refs/heads/release/*"], [], True),
])
def test_ref_matches(ref: str, include: list[str], exclude: list[str], ok: bool) -> None:
    assert ref_matches(ref, include, exclude, "main") is ok


@pytest.mark.parametrize("pattern,sample", [("v*", "v0"), ("release/**", "release/0"), ("v[0-9].?", "v0.0"), ("main", "main")])
def test_sample_ref_name(pattern: str, sample: str) -> None:
    assert sample_ref_name(pattern) == sample


def test_environment_parsing(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["alice"], teams=["release"], prevent_self_review=True, can_admins_bypass=False,
                   policy="custom", ref_policies=[("v*", "tag"), ("main", "branch")], apps=["release-gate"],
                   secrets=["PYPI"], wait_timer=5)
    s = fetch(gh.source(), gh.repo)
    env = s.environment("PyPI")  # names are case-insensitive on GitHub
    assert env is not None
    assert env.reviewers == ["alice", "team:release"]
    assert env.prevent_self_review and not env.can_admins_bypass
    assert env.ref_mode == "custom"
    assert [(p.name, p.type) for p in env.ref_policies or []] == [("v*", "tag"), ("main", "branch")]
    assert env.protection_apps == ["release-gate"]
    assert env.secrets == ["PYPI"]
    assert env.wait_timer == 5
    assert s.viewer == "admin"


def test_unreadable_things_are_none_and_named(gh: FakeGitHub) -> None:
    gh.deny_environments().deny_rulesets()
    s = fetch(gh.source(), gh.repo)
    assert s.environments is None and s.rulesets is None and s.repo_secrets is None
    assert any("environments" in u for u in s.unreadable)
    assert any("rulesets" in u for u in s.unreadable)


def test_bypass_list_unreadable_is_noted(gh: FakeGitHub) -> None:
    gh.ruleset("tags", "tag", ["~ALL"], [{"type": "creation"}], bypass=None)
    s = fetch(gh.source(), gh.repo)
    assert s.rulesets is not None and s.rulesets[0].bypass_actors is None
    assert "ruleset bypass lists (needs admin)" in s.unreadable


def test_repo_not_found() -> None:
    with pytest.raises(RepoNotFound):
        fetch(FakeGitHub().source(), "nobody/nothing")


def test_branch_protection_ruleset_only_branch_is_not_classic(gh: FakeGitHub) -> None:
    # GitHub reports protected=true for ruleset-only branches; protection.enabled is the classic flag.
    gh.set(f"repos/{gh.repo}/branches/main/protection", {"message": "Resource not accessible"}, 403)
    gh.set(f"repos/{gh.repo}/branches/main", {"protected": True, "protection": {"enabled": False}})
    src = gh.source()
    s = fetch(src, gh.repo)
    bp = branch_protection(src, s, "main")
    assert not bp.protected and bp.readable


def test_branch_protection_classic_unreadable(gh: FakeGitHub) -> None:
    gh.set(f"repos/{gh.repo}/branches/main/protection", {"message": "Resource not accessible"}, 403)
    gh.set(f"repos/{gh.repo}/branches/main", {"protected": True, "protection": {"enabled": True}})
    src = gh.source()
    s = fetch(src, gh.repo)
    bp = branch_protection(src, s, "main")
    assert bp.protected and not bp.readable
    assert any("classic branch protection" in u for u in s.unreadable)


def test_branch_protection_classic_readable(gh: FakeGitHub) -> None:
    gh.set(f"repos/{gh.repo}/branches/main/protection", {
        "required_pull_request_reviews": {"required_approving_review_count": 2},
        "enforce_admins": {"enabled": True},
    })
    src = gh.source()
    bp = branch_protection(src, fetch(src, gh.repo), "main")
    assert bp.protected and bp.readable and bp.required_approvals == 2 and bp.enforce_admins
