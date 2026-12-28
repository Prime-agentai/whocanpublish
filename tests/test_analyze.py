"""Scenario tests: one fake repository per threat-relevant configuration."""

from __future__ import annotations

from conftest import PYPI_OIDC, FakeGitHub, hardened
from whocanpublish.analyze import CLOSED, OPEN, UNKNOWN, RepoReport
from whocanpublish.scan import scan_repo

PYPI_SECRET = PYPI_OIDC.replace(
    "      - uses: pypa/gh-action-pypi-publish@release/v1",
    "      - uses: pypa/gh-action-pypi-publish@release/v1\n        with:\n          password: ${{ secrets.PYPI_TOKEN }}",
)
NO_ENV = PYPI_OIDC.replace("    environment:\n      name: pypi\n      url: https://pypi.org/p/widget\n", "")


def run(gh: FakeGitHub, text: str = PYPI_OIDC) -> RepoReport:
    gh.workflow("release.yml", text)
    return scan_repo(gh.source(), gh.repo)


def ids(report: RepoReport) -> set[str]:
    return {f.id for f in report.findings}


def gates(report: RepoReport, threat: str) -> tuple[str, str, str]:
    p = report.paths[0]
    return p.ref_gate[threat].state, p.approval_gate[threat].state, p.verdict[threat]


def test_hardened_repo_is_blocked_for_both_threats(gh: FakeGitHub) -> None:
    r = run(hardened(gh))
    assert gates(r, "reviewer") == (CLOSED, CLOSED, CLOSED)
    assert gates(r, "writer") == (CLOSED, CLOSED, CLOSED)
    assert r.findings == []


def test_no_environment_is_open_for_everyone(gh: FakeGitHub) -> None:
    r = run(gh, NO_ENV)
    assert r.paths[0].verdict == {"reviewer": OPEN, "writer": OPEN}
    assert ids(r) == {"WCP001"}
    assert r.findings[0].location == ".github/workflows/release.yml:12"


def test_environment_that_does_not_exist_yet(gh: FakeGitHub) -> None:
    r = run(gh)
    assert r.paths[0].verdict == {"reviewer": OPEN, "writer": OPEN}
    assert "WCP002" in ids(r)


def test_default_like_environment_self_review_and_no_ref_policy(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["maintainer"])
    r = run(gh)
    assert gates(r, "reviewer") == (OPEN, OPEN, OPEN)
    assert gates(r, "writer") == (OPEN, CLOSED, CLOSED)
    assert ids(r) == {"WCP003", "WCP005", "WCP006"}


def test_environment_without_reviewers(gh: FakeGitHub) -> None:
    gh.environment("pypi", wait_timer=10)
    r = run(gh)
    assert r.paths[0].verdict == {"reviewer": OPEN, "writer": OPEN}
    assert "10-minute wait timer" in r.paths[0].approval_gate["writer"].reason
    assert {"WCP003", "WCP004"} <= ids(r)
    assert "WCP006" not in ids(r)  # admin bypass is meaningless with nothing to bypass


def test_tag_policy_without_tag_ruleset(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["a", "b"], prevent_self_review=True, can_admins_bypass=False,
                   policy="custom", ref_policies=[("v*", "tag")])
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == OPEN
    assert "create tag 'v0'" in r.paths[0].ref_gate["writer"].reason
    assert ids(r) == {"WCP007"}
    assert r.paths[0].verdict == {"reviewer": CLOSED, "writer": CLOSED}  # still needs a second human


def test_tag_ruleset_with_unreadable_bypass_list(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["a"], policy="custom", ref_policies=[("v*", "tag")])
    gh.ruleset("tags", "tag", ["refs/tags/v*"], [{"type": "creation"}], bypass=None)
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == CLOSED
    assert r.paths[0].ref_gate["reviewer"].state == UNKNOWN
    assert r.paths[0].verdict["reviewer"] == UNKNOWN


def test_tag_ruleset_that_write_role_bypasses(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("v*", "tag")])
    gh.ruleset("tags", "tag", ["refs/tags/v*"], [{"type": "creation"}],
               bypass=[{"actor_type": "RepositoryRole", "actor_id": 4, "bypass_mode": "always"}])
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == OPEN
    assert "bypass" in r.paths[0].ref_gate["writer"].reason


def test_tag_ruleset_in_evaluate_mode_does_not_count(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("v*", "tag")])
    gh.ruleset("tags", "tag", ["refs/tags/v*"], [{"type": "creation"}], bypass=[], enforcement="evaluate")
    assert run(gh).paths[0].ref_gate["writer"].state == OPEN


def test_tag_ruleset_with_team_bypass_is_unknown(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("v*", "tag")])
    gh.ruleset("tags", "tag", ["~ALL"], [{"type": "creation"}], bypass=[{"actor_type": "Team", "actor_id": 9}])
    assert run(gh).paths[0].ref_gate["writer"].state == UNKNOWN


def test_branch_policy_main_with_self_mergeable_pr_rule(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["a", "b"], prevent_self_review=True, policy="custom", ref_policies=[("main", "branch")])
    gh.ruleset("main", "branch", ["~DEFAULT_BRANCH"],
               [{"type": "pull_request", "parameters": {"required_approving_review_count": 0}}], bypass=[])
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == OPEN
    assert "WCP008" in ids(r)


def test_branch_policy_main_with_required_approval(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("main", "branch")])
    gh.ruleset("main", "branch", ["~DEFAULT_BRANCH"],
               [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}], bypass=[])
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == CLOSED
    assert r.paths[0].ref_gate["reviewer"].state == CLOSED
    assert "WCP008" not in ids(r)


def test_branch_wildcard_policy_checks_creation(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("release/*", "branch")])
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == OPEN
    assert "create branch 'release/0'" in r.paths[0].ref_gate["writer"].reason


def test_protected_branches_policy_with_classic_protection(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="protected")
    gh.set(f"repos/{gh.repo}/branches/main/protection", {"required_pull_request_reviews": {"required_approving_review_count": 1}})
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == CLOSED
    assert r.paths[0].ref_gate["writer"].reason.startswith("protected branches only")


def test_any_open_policy_wins(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("v*", "tag"), ("dev", "branch")])
    gh.ruleset("tags", "tag", ["~ALL"], [{"type": "creation"}], bypass=[])
    r = run(gh)
    assert r.paths[0].ref_gate["writer"].state == OPEN
    assert "'dev'" in r.paths[0].ref_gate["writer"].reason


def test_empty_custom_policy_allows_nothing(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[])
    assert run(gh).paths[0].ref_gate["writer"].state == CLOSED


def test_protection_app_closes_approval(gh: FakeGitHub) -> None:
    gh.environment("pypi", apps=["release-gate"])
    r = run(gh)
    assert r.paths[0].approval_gate["reviewer"].state == CLOSED
    assert "release-gate" in r.paths[0].approval_gate["reviewer"].reason
    assert "WCP004" not in ids(r)


def test_sole_reviewer_with_self_review_blocked(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["solo"], prevent_self_review=True)
    r = run(gh)
    assert r.paths[0].approval_gate["reviewer"].state == CLOSED
    assert "only reviewer" in r.paths[0].approval_gate["reviewer"].reason


def test_repository_secret_skips_a_hardened_environment(gh: FakeGitHub) -> None:
    hardened(gh)
    gh.repo_secrets = ["PYPI_TOKEN"]
    r = run(gh, PYPI_SECRET)
    p = r.paths[0]
    assert p.secret_path is not None and p.secret_path.state == OPEN
    assert p.verdict == {"reviewer": OPEN, "writer": OPEN}
    assert {"WCP009", "WCP010"} <= ids(r)
    assert next(f for f in r.findings if f.id == "WCP009").severity == "high"


def test_environment_secret_keeps_the_gate(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["a", "b"], prevent_self_review=True, can_admins_bypass=False,
                   policy="custom", ref_policies=[("v*", "tag")], secrets=["PYPI_TOKEN"])
    gh.ruleset("tags", "tag", ["refs/tags/v*"], [{"type": "creation"}], bypass=[])
    gh.repo_secrets = []
    r = run(gh, PYPI_SECRET)
    assert r.paths[0].secret_path is not None and r.paths[0].secret_path.state == CLOSED
    assert r.paths[0].verdict == {"reviewer": CLOSED, "writer": CLOSED}
    assert ids(r) == {"WCP010"}


def test_secret_scope_unreadable_is_unknown(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["a", "b"], prevent_self_review=True, can_admins_bypass=False,
                   policy="custom", ref_policies=[("v*", "tag")], secrets=None)
    gh.ruleset("tags", "tag", ["refs/tags/v*"], [{"type": "creation"}], bypass=[])
    r = run(gh, PYPI_SECRET)
    assert r.paths[0].verdict == {"reviewer": UNKNOWN, "writer": UNKNOWN}
    wcp9 = next(f for f in r.findings if f.id == "WCP009")
    assert wcp9.severity == "info" and "unverified" in wcp9.title


def test_org_secret_when_both_lists_are_readable(gh: FakeGitHub) -> None:
    hardened(gh)
    gh.repo_secrets = []
    r = run(gh, PYPI_SECRET)
    assert r.paths[0].secret_path is not None
    assert "organization-level" in r.paths[0].secret_path.reason


def test_environments_unreadable(gh: FakeGitHub) -> None:
    gh.deny_environments()
    r = run(gh)
    assert r.paths[0].verdict == {"reviewer": UNKNOWN, "writer": UNKNOWN}
    assert r.findings == []


def test_dynamic_environment(gh: FakeGitHub) -> None:
    r = run(gh, PYPI_OIDC.replace("name: pypi", "name: ${{ inputs.env }}"))
    assert r.paths[0].verdict["writer"] == UNKNOWN
    assert ids(r) == {"WCP011"}


def test_github_release_is_direct_and_info_only(gh: FakeGitHub) -> None:
    text = "on:\n  push:\n    tags: ['v*']\njobs:\n  rel:\n    runs-on: x\n    permissions:\n      contents: write\n    steps:\n      - run: gh release create $GITHUB_REF_NAME dist/*\n"
    r = run(gh, text)
    assert r.paths[0].direct
    assert [(f.id, f.severity) for f in r.findings] == [("WCP012", "info")]


def test_findings_are_sorted_by_severity(gh: FakeGitHub) -> None:
    gh.environment("pypi", reviewers=["m"])
    sev = [f.severity for f in run(gh).findings]
    assert sev == sorted(sev, key=["high", "medium", "low", "info"].index)


def test_no_workflows(gh: FakeGitHub) -> None:
    r = scan_repo(gh.source(), gh.repo)
    assert r.paths == [] and r.workflows_scanned == 0


def test_broken_workflow_is_reported_not_fatal(gh: FakeGitHub) -> None:
    gh.workflow("broken.yml", "jobs: [oops")
    r = run(gh, NO_ENV)
    assert len(r.paths) == 1
    assert any("broken.yml" in e for e in r.workflow_errors)


def test_no_reviewers_but_reviewed_branch_is_low(gh: FakeGitHub) -> None:
    gh.environment("pypi", policy="custom", ref_policies=[("main", "branch")])
    gh.ruleset("main", "branch", ["~DEFAULT_BRANCH"],
               [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}], bypass=[])
    r = run(gh)
    wcp4 = next(f for f in r.findings if f.id == "WCP004")
    assert wcp4.severity == "low" and "code review" in wcp4.title
