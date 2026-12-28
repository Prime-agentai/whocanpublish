"""Join publish jobs to live settings and decide, per threat, whether one stolen token can release.

A release path is: the attacker gets their code onto a ref the environment
accepts (the *ref gate*), the deployment gets approved (the *approval gate*),
and the job's registry credential does the rest. A stored secret that is not
environment-scoped skips both gates (the *secret path*): any workflow on any
branch can read it.

Two threats are evaluated, both "one stolen token, nobody else involved":

* ``reviewer``: a token of a required reviewer. It can push, create tags,
  dispatch workflows and approve deployments over the REST API. It cannot
  change settings (no admin rights or no Administration scope).
* ``writer``: a token of a collaborator with write access who is not a reviewer.

An admin token can rewrite every setting below; no repository setting stops
that, so it is out of scope and stated once in the report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .settings import (
    ROLE_MAINTAIN,
    ROLE_WRITE,
    Environment,
    RepoSettings,
    Ruleset,
    branch_protection,
    sample_ref_name,
)
from .source import Source
from .workflows import OIDC_REGISTRIES, PublishJob

OPEN, CLOSED, UNKNOWN = "open", "closed", "unknown"
THREATS: dict[str, str] = {
    "reviewer": "stolen token of a required reviewer (push, tag, dispatch, approve; no settings rights)",
    "writer": "stolen token of a write collaborator who is not a reviewer",
}
SEVERITIES = ("high", "medium", "low", "info")


@dataclass(frozen=True)
class Gate:
    state: str
    reason: str


def combine(gates: Iterable[Gate], *, any_open: bool) -> Gate:
    """``any_open``: the attacker needs one open gate (alternatives); else all must be open."""
    items = list(gates)
    if not items:
        return Gate(CLOSED, "no way through") if any_open else Gate(OPEN, "nothing in the way")
    states = [g.state for g in items]
    if any_open:
        for g in items:
            if g.state == OPEN:
                return g
        for g in items:
            if g.state == UNKNOWN:
                return g
        return items[0]
    for g in items:
        if g.state == CLOSED:
            return g
    for g in items:
        if g.state == UNKNOWN:
            return g
    return Gate(OPEN, "; ".join(dict.fromkeys(g.reason for g in items)) if len(states) > 1 else items[0].reason)


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    title: str
    location: str
    fix: str


@dataclass
class PathResult:
    job: PublishJob
    environment: Environment | None
    direct: bool  # every step authenticates with the GitHub token: workflow gates do not apply
    ref_gate: dict[str, Gate]
    approval_gate: dict[str, Gate]
    secret_path: Gate | None
    verdict: dict[str, str]


@dataclass
class RepoReport:
    repo: str
    settings: RepoSettings
    paths: list[PathResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    workflow_errors: list[str] = field(default_factory=list)
    workflows_scanned: int = 0


# ---------------------------------------------------------------- ruleset helpers


def _bypass(rulesets: list[Ruleset], threat: str) -> Gate:
    """Can the threat's token bypass *every* blocking ruleset in ``rulesets``?"""
    results: list[Gate] = []
    for rs in rulesets:
        if rs.bypass_actors is None:
            if threat == "writer":
                results.append(Gate(CLOSED, f"ruleset {rs.name!r} blocks it (bypass list unreadable; assumed not on it)"))
            else:
                results.append(Gate(UNKNOWN, f"ruleset {rs.name!r} blocks it unless the token's owner is on its bypass list (cannot read it)"))
            continue
        roles = {int(a.get("actor_id") or 0) for a in rs.bypass_actors if a.get("actor_type") == "RepositoryRole"}
        teams = [a for a in rs.bypass_actors if a.get("actor_type") == "Team"]
        wanted = {ROLE_WRITE} if threat == "writer" else {ROLE_WRITE, ROLE_MAINTAIN}
        if roles & wanted:
            results.append(Gate(OPEN, f"ruleset {rs.name!r} lets the {'write' if threat == 'writer' else 'write/maintain'} role bypass it"))
        elif teams:
            results.append(Gate(UNKNOWN, f"ruleset {rs.name!r} has team bypass actors (membership not checked)"))
        else:
            results.append(Gate(CLOSED, f"ruleset {rs.name!r} blocks it"))
    return combine(results, any_open=False)


def _create_ref(settings: RepoSettings, kind: str, name: str, threat: str) -> Gate:
    full = f"refs/{'tags' if kind == 'tag' else 'heads'}/{name}"
    matching = settings.rulesets_for(kind, full)
    if matching is None:
        return Gate(UNKNOWN, f"cannot read rulesets to tell who may create {kind} {name!r}")
    blocking = [rs for rs in matching if rs.rule("creation") is not None]
    if not blocking:
        return Gate(OPEN, f"any write token can create {kind} {name!r} (no active {kind} ruleset restricts creation)")
    return _bypass(blocking, threat)


def _land_on_branch(src: Source, settings: RepoSettings, branch: str, threat: str) -> Gate:
    """Can the token get its own commit onto ``branch`` without another human?"""
    parts: list[Gate] = []
    matching = settings.rulesets_for("branch", f"refs/heads/{branch}")
    if matching is None:
        parts.append(Gate(UNKNOWN, "cannot read rulesets"))
    else:
        blocking = []
        for rs in matching:
            pr = rs.rule("pull_request")
            approvals = int(((pr or {}).get("parameters") or {}).get("required_approving_review_count") or 0)
            if rs.rule("update") is not None or approvals >= 1:
                blocking.append(rs)
        if blocking:
            parts.append(_bypass(blocking, threat))
    bp = branch_protection(src, settings, branch)
    if bp.protected and not bp.readable:
        parts.append(Gate(UNKNOWN, f"classic protection on {branch!r} cannot be read (needs admin)"))
    elif bp.protected and bp.required_approvals >= 1:
        if bp.has_bypass_allowances:
            parts.append(Gate(UNKNOWN, f"classic protection on {branch!r} has PR-review bypass allowances"))
        else:
            parts.append(Gate(CLOSED, f"classic protection on {branch!r} requires {bp.required_approvals} approval(s)"))
    if not parts:
        return Gate(OPEN, f"a write token can push to {branch!r} or merge its own PR (no approval required)")
    return combine(parts, any_open=False)


# ---------------------------------------------------------------- gates


def _resolve_env(job: PublishJob, settings: RepoSettings) -> tuple[Environment | None, Gate | None]:
    """The job's environment, or a gate that already decides both checks."""
    if job.environment is None:
        return None, Gate(OPEN, "no `environment:`, so no environment rules apply")
    if job.environment_dynamic:
        return None, Gate(UNKNOWN, f"environment name {job.environment!r} is an expression")
    if settings.environments is None:
        return None, Gate(UNKNOWN, "cannot read the repository's environments")
    env = settings.environment(job.environment)
    if env is None:
        return None, Gate(OPEN, f"environment {job.environment!r} does not exist; the first run creates it with no rules")
    return env, None


def ref_gate(src: Source, job: PublishJob, env: Environment, settings: RepoSettings, threat: str) -> Gate:
    if env.ref_mode == "any":
        return Gate(OPEN, f"environment {env.name!r} has no deployment branch policy: any branch or tag can deploy")
    if env.ref_mode == "protected":
        gate = _land_on_branch(src, settings, settings.default_branch, threat)
        return Gate(gate.state, f"protected branches only (checked {settings.default_branch!r}): {gate.reason}")
    if env.ref_policies is None:
        return Gate(UNKNOWN, f"cannot read deployment branch policies of {env.name!r}")
    if not env.ref_policies:
        return Gate(CLOSED, f"environment {env.name!r} allows no branches or tags")
    gates: list[Gate] = []
    for policy in env.ref_policies:
        wildcard = any(ch in policy.name for ch in "*?[")
        if policy.type == "tag":
            gates.append(_create_ref(settings, "tag", sample_ref_name(policy.name), threat))
        elif wildcard:
            gates.append(_create_ref(settings, "branch", sample_ref_name(policy.name), threat))
        else:
            gates.append(_land_on_branch(src, settings, policy.name, threat))
    return combine(gates, any_open=True)


def approval_gate(env: Environment, threat: str) -> Gate:
    if env.protection_apps:
        return Gate(CLOSED, f"protection app(s) {', '.join(env.protection_apps)} decide (their policy is not visible here)")
    if not env.has_reviewers:
        if env.protection_apps is None:
            return Gate(UNKNOWN, f"no required reviewers on {env.name!r}, and its protection apps cannot be read")
        timer = f"; only a {env.wait_timer}-minute wait timer" if env.wait_timer else ""
        return Gate(OPEN, f"environment {env.name!r} has no required reviewers{timer}")
    who = ", ".join(env.reviewers)
    if threat == "writer":
        return Gate(CLOSED, f"needs a click from a reviewer ({who})")
    if not env.prevent_self_review:
        return Gate(OPEN, f"self-review allowed: a reviewer's token ({who}) approves its own run over the REST API")
    if len(env.reviewers) == 1 and not env.reviewers[0].startswith("team:"):
        return Gate(CLOSED, f"self-review blocked and {who} is the only reviewer")
    return Gate(CLOSED, f"self-review blocked: needs a second reviewer ({who})")


def secret_path(job: PublishJob, env: Environment | None, settings: RepoSettings) -> Gate | None:
    names = job.secrets
    if not names:
        return None
    if env is None:
        return Gate(OPEN, f"secret(s) {', '.join(names)} are not environment-scoped: any branch's workflow can read them")
    gates: list[Gate] = []
    for name in names:
        in_env = env.secrets is not None and name in env.secrets
        if in_env:
            gates.append(Gate(CLOSED, f"{name} is an environment secret of {env.name!r}"))
        elif settings.repo_secrets is not None and name in settings.repo_secrets:
            gates.append(Gate(OPEN, f"{name} is a repository secret: any branch's workflow can read it without {env.name!r}"))
        elif env.secrets is not None and settings.repo_secrets is not None:
            gates.append(Gate(OPEN, f"{name} is not an environment secret (organization-level or missing)"))
        else:
            gates.append(Gate(UNKNOWN, f"cannot tell whether {name} is scoped to {env.name!r} (secret lists need admin)"))
    return combine(gates, any_open=True)


def _verdict(ref: Gate, approval: Gate, secret: Gate | None) -> str:
    env_path = combine([ref, approval], any_open=False).state
    if secret is None:
        return env_path
    if OPEN in (env_path, secret.state):
        return OPEN
    if UNKNOWN in (env_path, secret.state):
        return UNKNOWN
    return CLOSED


# ---------------------------------------------------------------- findings

TRUSTED_PUBLISHING_DOCS = {
    "pypi": "https://docs.pypi.org/trusted-publishers/",
    "npm": "https://docs.npmjs.com/trusted-publishers",
    "crates.io": "https://crates.io/docs/trusted-publishing",
    "rubygems": "https://guides.rubygems.org/trusted-publishing/",
    "nuget": "https://learn.microsoft.com/nuget/nuget-org/trusted-publishing",
    "jsr": "https://jsr.io/docs/publishing-packages",
}


def _findings(report: RepoReport) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(fid: str, severity: str, title: str, location: str, fix: str) -> None:
        key = (fid, location)
        if key not in seen:
            seen.add(key)
            out.append(Finding(fid, severity, title, location, fix))

    settings = report.settings
    for path in report.paths:
        job, env = path.job, path.environment
        where = f".github/workflows/{job.workflow}:{job.line}"
        regs = ", ".join(job.registries)
        if path.direct:
            add("WCP012", "info", f"{job.ref} publishes to {regs} with the GitHub token; a stolen write token can do the same directly over the API, so no workflow gate applies",
                where, "Publish build attestations (actions/attest-build-provenance) so consumers can check what CI built; for GitHub Releases also turn on immutable releases.")
            continue
        if job.environment is None:
            add("WCP001", "high", f"{job.ref} publishes to {regs} without an `environment:`; any branch can run it",
                where, "Add `environment: <name>` to the job, then give that environment required reviewers and a tag-only deployment policy.")
        elif job.environment_dynamic:
            add("WCP011", "info", f"{job.ref} picks its environment with an expression ({job.environment}); not resolved",
                where, "Use a literal environment name for publish jobs so its protection is reviewable.")
        elif settings.environments is not None and env is None:
            add("WCP002", "high", f"{job.ref} uses environment {job.environment!r}, which does not exist; the first run creates it unprotected",
                where, f"Create environment {job.environment!r} now (Settings → Environments) with required reviewers and a deployment policy.")
        if env is not None:
            loc = f"environment:{env.name}"
            if env.ref_mode == "any":
                add("WCP003", "high", f"environment {env.name!r} has no deployment branch policy; a pushed branch with an edited workflow can deploy to it",
                    loc, f"Settings → Environments → {env.name} → Deployment branches and tags → Selected, allow only your release tag pattern (e.g. `v*`).")
            if not env.has_reviewers and not env.protection_apps:
                fix = f"Add required reviewers to {env.name!r} and turn on 'Prevent self-review', or attach a protection app that needs a second factor."
                if path.ref_gate["writer"].state == OPEN:
                    add("WCP004", "high", f"environment {env.name!r} has no required reviewers or protection app; nothing waits for a human", loc, fix)
                else:
                    add("WCP004", "low", f"environment {env.name!r} has no required reviewers; the only human check is code review on the refs it accepts, never the release itself", loc, fix)
            if env.has_reviewers and not env.prevent_self_review and not env.protection_apps:
                add("WCP005", "medium", f"environment {env.name!r}: reviewers can approve their own runs, so one reviewer's stolen token both starts and approves a release",
                    loc, f"Turn on 'Prevent self-review' for {env.name!r} and keep at least two reviewers.")
            if (env.has_reviewers or env.protection_apps) and env.can_admins_bypass:
                add("WCP006", "medium", f"environment {env.name!r} lets administrators bypass its protection rules",
                    loc, f"Untick 'Allow administrators to bypass configured protection rules' for {env.name!r}.")
            if env.ref_mode == "custom" and env.ref_policies:
                for policy in env.ref_policies:
                    gate_w = path.ref_gate.get("writer")
                    if policy.type == "tag":
                        g = _create_ref(settings, "tag", sample_ref_name(policy.name), "writer")
                        if g.state == OPEN:
                            add("WCP007", "high", f"environment {env.name!r} accepts tags {policy.name!r}, and no tag ruleset restricts who creates them",
                                loc, f"Add a tag ruleset targeting `refs/tags/{policy.name}` with 'Restrict creations' (and updates, deletions), bypass for release managers only.")
                    elif gate_w is not None and gate_w.state == OPEN and not any(c in policy.name for c in "*?["):
                        add("WCP008", "medium", f"environment {env.name!r} accepts branch {policy.name!r}, which a write token can update without anyone else's approval",
                            loc, f"Require at least one approving review on {policy.name!r} (ruleset 'Require a pull request'), or deploy from tags only.")
        if path.secret_path is not None:
            if path.secret_path.state == OPEN and job.environment is not None:
                add("WCP009", "high", f"{job.ref}: {path.secret_path.reason}",
                    where, "Move the secret into the environment (Settings → Environments → <env> → Environment secrets) and delete the repository copy.")
            elif path.secret_path.state == UNKNOWN:
                add("WCP009", "info", f"{job.ref}: {path.secret_path.reason} (unverified)",
                    where, "Re-run with an admin token, or check that the publish secret exists only as an environment secret.")
            oidc_regs = [r for r in job.registries if r in OIDC_REGISTRIES]
            if oidc_regs and "secret" in job.methods:
                docs = TRUSTED_PUBLISHING_DOCS.get(oidc_regs[0], "")
                add("WCP010", "medium", f"{job.ref} publishes to {', '.join(oidc_regs)} with a long-lived secret ({', '.join(job.secrets)}); trusted publishing (OIDC) is available",
                    where, f"Switch to trusted publishing bound to this workflow and environment, then revoke the token. {docs}".strip())
    order = {s: i for i, s in enumerate(SEVERITIES)}
    out.sort(key=lambda f: (order.get(f.severity, 9), f.id, f.location))
    return out


# ---------------------------------------------------------------- entry


def analyze(src: Source, settings: RepoSettings, jobs: list[PublishJob]) -> RepoReport:
    report = RepoReport(repo=settings.repo, settings=settings)
    for job in jobs:
        direct = all(step.method == "github-token" for step in job.steps)
        env, decided = _resolve_env(job, settings)
        refs: dict[str, Gate] = {}
        approvals: dict[str, Gate] = {}
        verdict: dict[str, str] = {}
        secret = secret_path(job, env, settings)
        for threat in THREATS:
            if direct:
                refs[threat] = approvals[threat] = Gate(OPEN, "GitHub token: the API does this without the workflow")
                verdict[threat] = OPEN
                continue
            if env is None:
                assert decided is not None
                refs[threat] = decided
                approvals[threat] = decided if decided.state != OPEN or job.environment is None else Gate(OPEN, "new environment has no reviewers")
            else:
                refs[threat] = ref_gate(src, job, env, settings, threat)
                approvals[threat] = approval_gate(env, threat)
            verdict[threat] = _verdict(refs[threat], approvals[threat], secret)
        report.paths.append(PathResult(job, env, direct, refs, approvals, secret, verdict))
    report.findings = _findings(report)
    return report
