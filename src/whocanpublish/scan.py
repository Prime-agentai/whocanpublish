"""Scan one repository: fetch its workflows and settings, then analyze."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from .analyze import RepoReport, analyze
from .settings import fetch
from .source import Source
from .reusable import collect_jobs


def remote_workflows(src: Source, repo: str, ref: str) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    resp = src.get(f"repos/{repo}/contents/.github/workflows?ref={quote(ref, safe='')}")
    if resp.status == 404:
        return {}, errors
    if not resp.ok or not isinstance(resp.body, list):
        return {}, [f"cannot list .github/workflows (HTTP {resp.status})"]
    files: dict[str, str] = {}
    for entry in resp.body:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", ""))
        if entry.get("type") != "file" or not name.endswith((".yml", ".yaml")):
            continue
        got = src.get(f"repos/{repo}/contents/{quote(str(entry.get('path')))}?ref={quote(ref, safe='')}", raw=True)
        if got.ok and isinstance(got.body, str):
            files[name] = got.body
        else:
            errors.append(f"{name}: cannot read (HTTP {got.status})")
    return files, errors


def local_workflows(directory: Path) -> dict[str, str]:
    return {
        p.name: p.read_text(encoding="utf-8", errors="replace")
        for p in sorted(directory.iterdir())
        if p.is_file() and p.suffix in (".yml", ".yaml")
    }


def scan_repo(src: Source, repo: str, workflows_dir: Path | None = None, ref: str | None = None) -> RepoReport:
    settings = fetch(src, repo)
    errors: list[str]
    if workflows_dir is not None:
        files, errors = local_workflows(workflows_dir), []
    else:
        files, errors = remote_workflows(src, repo, ref or settings.default_branch)

    def fetch_remote(owner_repo: str, path: str, ref: str) -> tuple[str | None, str]:
        got = src.get(f"repos/{owner_repo}/contents/{quote(path)}?ref={quote(ref, safe='')}", raw=True)
        if got.ok and isinstance(got.body, str):
            return got.body, ""
        return None, f"HTTP {got.status}"

    jobs, notes = collect_jobs(files, fetch_remote)
    errors.extend(notes)
    report = analyze(src, settings, jobs)
    report.workflow_errors = errors
    report.workflows_scanned = len(files)
    return report
