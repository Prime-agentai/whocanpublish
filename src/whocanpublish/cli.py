"""Command line: ``whocanpublish OWNER/REPO [...]``."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from . import __version__
from .analyze import SEVERITIES, RepoReport
from .report import render_json, render_markdown, render_text
from .scan import scan_repo
from .settings import RepoNotFound
from .source import HttpSource, RecordingSource, ReplaySource, Source, SourceError

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _repo_arg(value: str) -> str:
    value = value.strip()
    for prefix in ("https://github.com/", "http://github.com/", "github.com/"):
        if value.startswith(prefix):
            value = value[len(prefix):]
    value = value.removesuffix(".git").strip("/")
    if not REPO_RE.match(value):
        raise argparse.ArgumentTypeError(f"expected OWNER/REPO, got {value!r}")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="whocanpublish",
        description=(
            "Can one stolen GitHub token publish your package? Joins your publish workflows to the "
            "live environment, ruleset and secret settings that gate them. Read-only."
        ),
    )
    p.add_argument("repos", nargs="*", type=_repo_arg, metavar="OWNER/REPO",
                   help="repositories to check (default: $GITHUB_REPOSITORY)")
    p.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p.add_argument("--fail-on", choices=(*SEVERITIES[:-1], "never"), default="high",
                   help="exit 1 if a finding at or above this severity exists (default: high)")
    p.add_argument("--workflows", type=Path, metavar="DIR",
                   help="read workflow files from DIR instead of the default branch (one repo only)")
    p.add_argument("--ref", help="read workflow files from this branch or tag instead of the default branch")
    p.add_argument("--record", type=Path, metavar="FILE", help="save every API response to FILE")
    p.add_argument("--replay", type=Path, metavar="FILE", help="answer from a recorded FILE, no network")
    p.add_argument("--version", action="version", version=f"whocanpublish {__version__}")
    return p


def _exit_code(reports: list[RepoReport], fail_on: str) -> int:
    if fail_on == "never":
        return EXIT_OK
    limit = SEVERITIES.index(fail_on)
    worst = [SEVERITIES.index(f.severity) for r in reports for f in r.findings]
    return EXIT_FINDINGS if worst and min(worst) <= limit else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:  # legacy Windows consoles cannot encode › and →
            reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    repos: list[str] = list(args.repos)
    if not repos and os.environ.get("GITHUB_REPOSITORY"):
        repos = [_repo_arg(os.environ["GITHUB_REPOSITORY"])]
    if not repos:
        print("whocanpublish: give at least one OWNER/REPO", file=sys.stderr)
        return EXIT_ERROR
    if args.workflows is not None and (len(repos) != 1 or not args.workflows.is_dir()):
        print("whocanpublish: --workflows needs exactly one repo and an existing directory", file=sys.stderr)
        return EXIT_ERROR
    if args.record and args.replay:
        print("whocanpublish: --record and --replay are exclusive", file=sys.stderr)
        return EXIT_ERROR

    try:
        source: Source = ReplaySource(args.replay) if args.replay else HttpSource()
    except SourceError as err:
        print(f"whocanpublish: {err}", file=sys.stderr)
        return EXIT_ERROR
    recorder = RecordingSource(source) if args.record else None
    src: Source = recorder or source

    reports: list[RepoReport] = []
    status = EXIT_OK
    for repo in repos:
        try:
            reports.append(scan_repo(src, repo, args.workflows, args.ref))
        except (RepoNotFound, SourceError) as err:
            print(f"whocanpublish: {err}", file=sys.stderr)
            status = EXIT_ERROR
    if recorder is not None:
        recorder.save(args.record)

    if args.format == "json":
        sys.stdout.write(render_json(reports))
    elif args.format == "markdown":
        sys.stdout.write("\n".join(render_markdown(r) for r in reports))
    else:
        sys.stdout.write("\n".join(render_text(r) for r in reports))
    if status == EXIT_ERROR:
        return status
    return _exit_code(reports, args.fail_on)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
