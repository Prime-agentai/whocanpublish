"""Render reports as terminal text, JSON, or GitHub-flavoured Markdown (job summaries)."""

from __future__ import annotations

import json
from typing import Any

from .analyze import CLOSED, OPEN, THREATS, Gate, PathResult, RepoReport

VERDICT_TEXT = {OPEN: "PUBLISHABLE", CLOSED: "blocked", "unknown": "unknown"}
ADMIN_NOTE = (
    "Out of scope: a token with admin rights can rewrite every setting above "
    "(environments, rulesets), so only org-level token policy and 2FA/SSO stop that."
)


def _gate_cell(gate: Gate) -> str:
    return {OPEN: "OPEN", CLOSED: "closed", "unknown": "?"}[gate.state]


def _job_header(path: PathResult) -> str:
    job = path.job
    methods = "/".join(job.methods)
    env = f'environment "{job.environment}"' if job.environment else "no environment"
    return f"{job.ref}  →  {', '.join(job.registries)} via {methods}, {env}"


def render_text(report: RepoReport) -> str:
    s = report.settings
    lines = [f"whocanpublish {report.repo}  (default branch {s.default_branch}, read with {s.viewer} access)", ""]
    if not report.paths:
        lines.append(f"No publish jobs found in {report.workflows_scanned} workflow file(s).")
    for path in report.paths:
        lines.append(_job_header(path))
        triggers = "; ".join(t.describe() for t in path.job.triggers) or "(none)"
        lines.append(f"  triggers   {triggers}")
        if path.job.reusable:
            lines.append(f"  runs       reusable workflow {path.job.reusable} (the caller's environment, secrets and trigger)")
        if path.direct:
            lines.append("  verdict    direct: a write token can do this over the API, no workflow gate applies")
            lines.append("")
            continue
        lines.append(f"  {'':10} {'reviewer token':<16}{'write token':<14}")
        for label, gates in (("ref gate", path.ref_gate), ("approval", path.approval_gate)):
            r, w = gates["reviewer"], gates["writer"]
            lines.append(f"  {label:<10} {_gate_cell(r):<16}{_gate_cell(w):<14}{r.reason}")
            if w.reason != r.reason:
                lines.append(f"  {'':10} {'':16}{'':14}write token: {w.reason}")
        if path.secret_path is not None:
            g = path.secret_path
            lines.append(f"  {'secret':<10} {_gate_cell(g):<16}{_gate_cell(g):<14}{g.reason}")
        v = path.verdict
        lines.append(f"  {'verdict':<10} {VERDICT_TEXT[v['reviewer']]:<16}{VERDICT_TEXT[v['writer']]:<14}")
        lines.append("")
    if report.findings:
        lines.append("findings")
        for f in report.findings:
            lines.append(f"  {f.severity.upper():<7}{f.id}  {f.title}")
            lines.append(f"  {'':7}       at  {f.location}")
            lines.append(f"  {'':7}      fix  {f.fix}")
        lines.append("")
    notes = list(dict.fromkeys(s.unreadable + report.workflow_errors))
    if notes:
        lines.append("could not read (verdicts that depend on these say '?')")
        lines.extend(f"  - {n}" for n in notes)
        lines.append("")
    if report.paths:
        lines.append("threats: " + "; ".join(f"{k} = {v}" for k, v in THREATS.items()))
        lines.append(ADMIN_NOTE)
    return "\n".join(lines).rstrip() + "\n"


def _gate_json(gate: Gate) -> dict[str, str]:
    return {"state": gate.state, "reason": gate.reason}


def to_dict(report: RepoReport) -> dict[str, Any]:
    s = report.settings
    return {
        "repo": report.repo,
        "default_branch": s.default_branch,
        "viewer_access": s.viewer,
        "workflows_scanned": report.workflows_scanned,
        "publish_jobs": [
            {
                "workflow": p.job.workflow,
                "job": p.job.job_id,
                "line": p.job.line,
                "environment": p.job.environment,
                "registries": p.job.registries,
                "methods": p.job.methods,
                "secrets": p.job.secrets,
                "triggers": [t.describe() for t in p.job.triggers],
                "reusable": p.job.reusable,
                "direct": p.direct,
                "gates": {
                    threat: {
                        "ref": _gate_json(p.ref_gate[threat]),
                        "approval": _gate_json(p.approval_gate[threat]),
                    }
                    for threat in THREATS
                },
                "secret_path": _gate_json(p.secret_path) if p.secret_path else None,
                "verdict": p.verdict,
            }
            for p in report.paths
        ],
        "findings": [
            {"id": f.id, "severity": f.severity, "title": f.title, "location": f.location, "fix": f.fix}
            for f in report.findings
        ],
        "unreadable": list(dict.fromkeys(s.unreadable)),
        "workflow_errors": report.workflow_errors,
        "threats": THREATS,
    }


def render_json(reports: list[RepoReport]) -> str:
    return json.dumps({"version": 1, "repos": [to_dict(r) for r in reports]}, indent=2) + "\n"


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: RepoReport) -> str:
    lines = [f"### whocanpublish: `{report.repo}`", ""]
    if not report.paths:
        lines.append(f"No publish jobs found in {report.workflows_scanned} workflow file(s).")
        return "\n".join(lines) + "\n"
    lines += ["| publish job | registry | reviewer token | write token |", "|---|---|---|---|"]
    for p in report.paths:
        v = p.verdict
        cell = "direct API" if p.direct else None
        lines.append(
            f"| `{_md(p.job.ref)}` | {', '.join(p.job.registries)} | "
            f"{cell or VERDICT_TEXT[v['reviewer']]} | {cell or VERDICT_TEXT[v['writer']]} |"
        )
    if report.findings:
        lines += ["", "| severity | id | finding | fix |", "|---|---|---|---|"]
        for f in report.findings:
            lines.append(f"| {f.severity} | {f.id} | {_md(f.title)} (`{_md(f.location)}`) | {_md(f.fix)} |")
    if report.settings.unreadable:
        lines += ["", "Could not read: " + "; ".join(dict.fromkeys(report.settings.unreadable))]
    return "\n".join(lines) + "\n"
