"""Reusable-workflow calls: the caller holds no steps, the callee holds the publish job."""

from __future__ import annotations

from conftest import PYPI_OIDC, FakeGitHub, hardened
from whocanpublish.analyze import RepoReport
from whocanpublish.reusable import collect_jobs
from whocanpublish.scan import scan_repo

CALLEE = """
name: publish
on:
  workflow_call:
    secrets:
      PYPI_TOKEN:
        required: false
jobs:
  pub:
    runs-on: ubuntu-latest
    environment: pypi
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PYPI_TOKEN }}
"""
CALLER = """
name: release
on:
  push:
    tags: ["v*"]
jobs:
  call:
    uses: %s
%s
"""


def caller(uses: str, secrets: str = "    secrets: inherit") -> str:
    return CALLER % (uses, secrets)


def scan(gh: FakeGitHub) -> RepoReport:
    return scan_repo(gh.source(), gh.repo)


def test_local_callee_runs_on_the_callers_trigger(gh: FakeGitHub) -> None:
    gh.workflow("release.yml", caller("./.github/workflows/publish.yml")).workflow("publish.yml", CALLEE)
    report = scan(gh.environment("pypi", reviewers=["a"], secrets=[]))
    assert len(report.paths) == 1  # the callee is not also reported standalone
    job = report.paths[0].job
    assert job.ref == "release.yml › call › pub"
    assert [t.describe() for t in job.triggers] == ["push tag:v*"]
    assert job.reusable == "./.github/workflows/publish.yml"
    assert job.secrets == ["PYPI_TOKEN"]
    assert job.environment == "pypi"


def test_callee_with_its_own_events_is_still_reported_directly() -> None:
    callee = CALLEE.replace("  workflow_call:", "  workflow_dispatch:\n  workflow_call:")
    jobs, notes = collect_jobs(
        {"release.yml": caller("./.github/workflows/publish.yml"), "publish.yml": callee}, lambda *_: (None, "x"))
    assert notes == []
    assert sorted((j.ref, tuple(t.event for t in j.triggers)) for j in jobs) == [
        ("publish.yml › pub", ("workflow_dispatch",)),
        ("release.yml › call › pub", ("push",)),
    ]


def test_uncalled_workflow_call_file_keeps_its_own_job() -> None:
    jobs, _ = collect_jobs({"publish.yml": CALLEE}, lambda *_: (None, "x"))
    assert [j.ref for j in jobs] == ["publish.yml › pub"]
    assert [t.event for t in jobs[0].triggers] == ["workflow_call"]


def test_remote_callee_is_fetched_and_assessed(gh: FakeGitHub) -> None:
    gh.workflow("release.yml", caller("acme-org/shared/.github/workflows/pypi.yml@v2"))
    gh.set("repos/acme-org/shared/contents/.github/workflows/pypi.yml?ref=v2", CALLEE, raw=True)
    report = scan(gh.environment("pypi", reviewers=["a"], secrets=["PYPI_TOKEN"]))
    assert [p.job.ref for p in report.paths] == ["release.yml › call › pub"]
    assert report.paths[0].job.reusable == "acme-org/shared/.github/workflows/pypi.yml@v2"
    assert report.workflow_errors == []
    # PYPI_TOKEN is an environment secret of 'pypi' in the calling repo: scoped, so the secret path is closed.
    assert report.paths[0].secret_path is not None and report.paths[0].secret_path.state == "closed"


def test_unreadable_remote_callee_is_a_note_not_silence(gh: FakeGitHub) -> None:
    gh.workflow("release.yml", caller("acme-org/shared/.github/workflows/pypi.yml@v2"))
    report = scan(hardened(gh))
    assert report.paths == []
    assert len(report.workflow_errors) == 1
    note = report.workflow_errors[0]
    assert "release.yml › call" in note and "pypi.yml@v2" in note and "HTTP 404" in note and "not assessed" in note


def test_missing_local_callee_is_a_note() -> None:
    jobs, notes = collect_jobs({"release.yml": caller("./.github/workflows/gone.yml")}, lambda *_: (None, "x"))
    assert jobs == [] and "no such file" in notes[0]


def test_secret_mapping_renames_callee_secrets() -> None:
    mapped = caller("./.github/workflows/publish.yml", "    secrets:\n      PYPI_TOKEN: ${{ secrets.REAL_PYPI }}")
    jobs, _ = collect_jobs({"release.yml": mapped, "publish.yml": CALLEE}, lambda *_: (None, "x"))
    assert jobs[0].secrets == ["REAL_PYPI"]


def test_unpassed_secret_leaves_the_callee_without_a_credential() -> None:
    none_passed = caller("./.github/workflows/publish.yml", "")
    jobs, _ = collect_jobs({"release.yml": none_passed, "publish.yml": CALLEE}, lambda *_: (None, "x"))
    assert jobs[0].secrets == [] and jobs[0].methods == ["unknown"]


def test_nested_calls_compose_secret_mappings_and_keep_top_trigger() -> None:
    middle = "on: workflow_call\njobs:\n  inner:\n    uses: ./.github/workflows/publish.yml\n    secrets:\n      PYPI_TOKEN: ${{ secrets.MID }}\n"
    top = caller("./.github/workflows/middle.yml", "    secrets:\n      MID: ${{ secrets.TOP_SECRET }}")
    jobs, notes = collect_jobs({"release.yml": top, "middle.yml": middle, "publish.yml": CALLEE}, lambda *_: (None, "x"))
    assert notes == []
    assert [(j.ref, j.secrets) for j in jobs] == [("release.yml › call › pub", ["TOP_SECRET"])]
    assert [t.event for t in jobs[0].triggers] == ["push"]


def test_call_loop_terminates() -> None:
    loop = "on: workflow_call\njobs:\n  again:\n    uses: ./.github/workflows/loop.yml\n"
    entry = caller("./.github/workflows/loop.yml")
    jobs, notes = collect_jobs({"release.yml": entry, "loop.yml": loop}, lambda *_: (None, "x"))
    assert jobs == [] and any("nest too deeply or loop" in n for n in notes)


def test_same_remote_callee_is_fetched_once() -> None:
    two = "on: push\njobs:\n  a:\n    uses: o/r/.github/workflows/p.yml@v1\n  b:\n    uses: o/r/.github/workflows/p.yml@v1\n"
    seen: list[tuple[str, str, str]] = []

    def fetch(repo: str, path: str, ref: str) -> tuple[str | None, str]:
        seen.append((repo, path, ref))
        return CALLEE, ""

    jobs, _ = collect_jobs({"w.yml": two}, fetch)
    assert len(seen) == 1 and [j.ref for j in jobs] == ["w.yml › a › pub", "w.yml › b › pub"]


def test_plain_publish_workflow_is_unchanged(gh: FakeGitHub) -> None:
    gh.workflow("release.yml", PYPI_OIDC)
    report = scan(gh.environment("pypi", reviewers=["a"], secrets=[]))
    assert [p.job.ref for p in report.paths] == ["release.yml › publish"]
    assert report.paths[0].job.reusable is None


def test_unreadable_callees_collapse_into_few_notes() -> None:
    many = "on: push\njobs:\n" + "".join(
        f"  j{i}:\n    uses: o/r/.github/workflows/w{i % 5}.yml@v1\n" for i in range(10))
    jobs, notes = collect_jobs({"ci.yml": many}, lambda *_: (None, "HTTP 404"))
    assert jobs == []
    assert len(notes) == 4  # three named callees + one summary line
    assert "(and 1 more call(s))" in notes[0]
    assert notes[3].startswith("4 more reusable workflow call(s) to 2 other workflow(s)")


def test_cross_repo_fetches_are_capped() -> None:
    many = "on: push\njobs:\n" + "".join(f"  j{i}:\n    uses: o/r/.github/workflows/w{i}.yml@v1\n" for i in range(30))
    seen: list[str] = []

    def fetch(repo: str, path: str, ref: str) -> tuple[str | None, str]:
        seen.append(path)
        return None, "HTTP 404"

    _, notes = collect_jobs({"ci.yml": many}, fetch)
    assert len(seen) == 20
    assert any("fetch limit reached" in n or "could not be read" in n for n in notes)
