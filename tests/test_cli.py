from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import PYPI_OIDC, FakeGitHub, hardened
from whocanpublish.cli import main

ROOT = Path(__file__).resolve().parent.parent


def replay_file(tmp_path: Path, gh: FakeGitHub) -> Path:
    file = tmp_path / "replay.json"
    file.write_text(json.dumps(gh.source().data), encoding="utf-8")
    return file


def test_text_output_and_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = FakeGitHub().workflow("release.yml", PYPI_OIDC)
    gh.environment("pypi", reviewers=["maintainer"])
    code = main(["--replay", str(replay_file(tmp_path, gh)), gh.repo])
    out = capsys.readouterr().out
    assert code == 1
    assert "release.yml › publish  →  pypi via oidc, environment \"pypi\"" in out
    assert "PUBLISHABLE" in out and "blocked" in out
    assert "WCP003" in out and "fix  Settings → Environments → pypi" in out


def test_fail_on_levels(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = FakeGitHub().workflow("release.yml", PYPI_OIDC)
    gh.environment("pypi", reviewers=["a", "b"], prevent_self_review=True, policy="custom", ref_policies=[("v*", "tag")])
    gh.ruleset("t", "tag", ["~ALL"], [{"type": "creation"}], bypass=[])
    f = str(replay_file(tmp_path, gh))
    assert main(["--replay", f, gh.repo]) == 0  # only WCP006 (medium) remains
    assert main(["--replay", f, "--fail-on", "medium", gh.repo]) == 1
    assert main(["--replay", f, "--fail-on", "never", gh.repo]) == 0
    capsys.readouterr()


def test_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = hardened(FakeGitHub()).workflow("release.yml", PYPI_OIDC)
    assert main(["--replay", str(replay_file(tmp_path, gh)), "--format", "json", gh.repo]) == 0
    doc = json.loads(capsys.readouterr().out)
    job = doc["repos"][0]["publish_jobs"][0]
    assert doc["version"] == 1
    assert job["verdict"] == {"reviewer": "closed", "writer": "closed"}
    assert job["gates"]["writer"]["approval"]["state"] == "closed"
    assert job["registries"] == ["pypi"]


def test_markdown_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = FakeGitHub().workflow("release.yml", PYPI_OIDC)
    main(["--replay", str(replay_file(tmp_path, gh)), "--format", "markdown", "--fail-on", "never", gh.repo])
    out = capsys.readouterr().out
    assert "| `release.yml › publish` | pypi | PUBLISHABLE | PUBLISHABLE |" in out
    assert "WCP002" in out


def test_record_then_replay_gives_identical_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = FakeGitHub().workflow("release.yml", PYPI_OIDC)
    gh.environment("pypi", reviewers=["x"])
    first = replay_file(tmp_path, gh)
    recorded = tmp_path / "rec.json"
    main(["--replay", str(first), "--format", "json", gh.repo])
    a = capsys.readouterr().out
    # --record wraps the live source; here the "live" source is itself a replay via env-free HttpSource stub.
    from whocanpublish import cli as cli_mod
    from whocanpublish.source import ReplaySource

    original = cli_mod.HttpSource
    cli_mod.HttpSource = lambda: ReplaySource(first)  # type: ignore[assignment,misc]
    try:
        main(["--record", str(recorded), "--format", "json", gh.repo])
    finally:
        cli_mod.HttpSource = original  # type: ignore[misc]
    b = capsys.readouterr().out
    main(["--replay", str(recorded), "--format", "json", gh.repo])
    c = capsys.readouterr().out
    assert a == b == c
    assert len(json.loads(recorded.read_text())) >= 5


def test_local_workflows_dir(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = hardened(FakeGitHub())  # no workflows in the fake repo itself
    wf = tmp_path / "wf"
    wf.mkdir()
    (wf / "release.yml").write_text(PYPI_OIDC.replace("name: pypi", "name: staging"), encoding="utf-8")
    code = main(["--replay", str(replay_file(tmp_path, gh)), "--workflows", str(wf), gh.repo])
    assert code == 1 and "WCP002" in capsys.readouterr().out


def test_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    assert main([]) == 2
    with pytest.raises(SystemExit) as exc:
        main(["not a repo"])
    assert exc.value.code == 2
    assert main(["--replay", str(tmp_path / "missing.json"), "a/b"]) == 2
    assert main(["--workflows", str(tmp_path / "nope"), "a/b"]) == 2
    assert main(["--record", "x", "--replay", "y", "a/b"]) == 2
    capsys.readouterr()


def test_repo_url_forms_and_github_repository_default(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    gh = FakeGitHub()
    f = str(replay_file(tmp_path, gh))
    assert main(["--replay", f, "https://github.com/acme/widget.git"]) == 0
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widget")
    assert main(["--replay", f]) == 0
    assert "No publish jobs found" in capsys.readouterr().out


def test_missing_repo_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = str(replay_file(tmp_path, FakeGitHub()))
    assert main(["--replay", f, "acme/other"]) == 2
    assert "not found" in capsys.readouterr().err


def test_module_entrypoint(tmp_path: Path) -> None:
    gh = FakeGitHub()
    out = subprocess.run([sys.executable, "-m", "whocanpublish", "--replay", str(replay_file(tmp_path, gh)), gh.repo],
                         capture_output=True, text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert out.returncode == 0, out.stderr
    assert "No publish jobs found in 0 workflow file(s)." in out.stdout


def test_markdown_escapes_pipes_in_expression_environments(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh = FakeGitHub().workflow("release.yml", PYPI_OIDC.replace("name: pypi", "name: ${{ inputs.dev && 'test' || 'pypi' }}"))
    main(["--replay", str(replay_file(tmp_path, gh)), "--format", "markdown", "--fail-on", "never", gh.repo])
    row = next(line for line in capsys.readouterr().out.splitlines() if "WCP011" in line)
    assert row.count(" | ") == 3 and "\\|\\|" in row
