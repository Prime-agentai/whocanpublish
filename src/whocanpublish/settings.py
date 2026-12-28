"""Read the live repository settings that gate a publish job.

Everything here is a GET. Anything the token cannot read is kept as ``None``
("cannot read") and named in :attr:`RepoSettings.unreadable`, so the report
can say exactly which verdicts depend on settings it could not see.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from .source import Source

# GitHub's built-in repository role ids, as used in ruleset bypass_actors.
ROLE_MAINTAIN = 2
ROLE_WRITE = 4
ROLE_ADMIN = 5


@dataclass(frozen=True)
class RefPolicy:
    name: str
    type: str  # "branch" | "tag"


@dataclass
class Environment:
    name: str
    exists: bool = True
    reviewers: list[str] = field(default_factory=list)
    prevent_self_review: bool = False
    wait_timer: int = 0
    # "any" (no deployment branch policy), "protected" (protected branches only), "custom"
    ref_mode: str = "any"
    ref_policies: list[RefPolicy] | None = None  # None = cannot read
    can_admins_bypass: bool = True
    protection_apps: list[str] | None = None  # custom deployment protection rules; None = cannot read
    secrets: list[str] | None = None  # environment secret names; None = cannot read

    @property
    def has_reviewers(self) -> bool:
        return bool(self.reviewers)


@dataclass
class Ruleset:
    id: int
    name: str
    target: str  # "branch" | "tag" | "push"
    enforcement: str  # "active" | "evaluate" | "disabled"
    include: list[str]
    exclude: list[str]
    rules: list[dict[str, Any]]
    bypass_actors: list[dict[str, Any]] | None  # None = cannot read (needs admin)

    def rule(self, rule_type: str) -> dict[str, Any] | None:
        for rule in self.rules:
            if rule.get("type") == rule_type:
                return rule
        return None


@dataclass
class BranchProtection:
    """Classic branch protection for one branch."""

    protected: bool
    readable: bool
    required_approvals: int = 0
    enforce_admins: bool = False
    has_bypass_allowances: bool = False


@dataclass
class RepoSettings:
    repo: str
    default_branch: str
    viewer: str  # "admin" | "maintain" | "write" | "read" | "unknown"
    environments: dict[str, Environment] | None  # keyed by lower-case name; None = cannot read
    rulesets: list[Ruleset] | None
    repo_secrets: list[str] | None
    branch_protection: dict[str, BranchProtection] = field(default_factory=dict)
    unreadable: list[str] = field(default_factory=list)

    def environment(self, name: str) -> Environment | None:
        if self.environments is None:
            return None
        return self.environments.get(name.lower())

    def rulesets_for(self, target: str, ref: str) -> list[Ruleset] | None:
        """Active rulesets of ``target`` kind whose conditions match the full ``ref``."""
        if self.rulesets is None:
            return None
        return [
            rs
            for rs in self.rulesets
            if rs.target == target and rs.enforcement == "active"
            and ref_matches(ref, rs.include, rs.exclude, self.default_branch)
        ]


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern[i: i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def ref_matches(ref: str, include: list[str], exclude: list[str], default_branch: str) -> bool:
    """GitHub ruleset ``ref_name`` condition semantics (``~ALL``, ``~DEFAULT_BRANCH``, fnmatch)."""

    def hit(pattern: str) -> bool:
        if pattern == "~ALL":
            return True
        if pattern == "~DEFAULT_BRANCH":
            return ref == f"refs/heads/{default_branch}"
        return bool(_glob_to_regex(pattern).match(ref))

    return any(hit(p) for p in include) and not any(hit(p) for p in exclude)


def sample_ref_name(pattern: str) -> str:
    """A concrete name an attacker could create that matches a policy pattern (``v*`` -> ``v0``)."""
    name = pattern.replace("**", "0").replace("*", "0").replace("?", "0")
    return re.sub(r"\[([^\]]+)\]", lambda m: m.group(1).lstrip("!^")[:1] or "0", name)


def _viewer(repo_json: dict[str, Any]) -> str:
    perms = repo_json.get("permissions")
    if not isinstance(perms, dict):
        return "unknown"
    for key, label in (("admin", "admin"), ("maintain", "maintain"), ("push", "write")):
        if perms.get(key):
            return label
    return "read"


class RepoNotFound(LookupError):
    pass


def _list(body: Any, key: str) -> list[dict[str, Any]]:
    if isinstance(body, dict) and isinstance(body.get(key), list):
        return [x for x in body[key] if isinstance(x, dict)]
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    return []


def _environment(src: Source, repo: str, raw: dict[str, Any], unreadable: list[str]) -> Environment:
    name = str(raw.get("name", ""))
    env = Environment(name=name, can_admins_bypass=bool(raw.get("can_admins_bypass", True)))
    for rule in raw.get("protection_rules") or []:
        kind = rule.get("type")
        if kind == "required_reviewers":
            env.prevent_self_review = bool(rule.get("prevent_self_review", False))
            for entry in rule.get("reviewers") or []:
                who = entry.get("reviewer") or {}
                if entry.get("type") == "Team":
                    env.reviewers.append("team:" + str(who.get("slug") or who.get("name") or "?"))
                else:
                    env.reviewers.append(str(who.get("login") or "?"))
        elif kind == "wait_timer":
            env.wait_timer = int(rule.get("wait_timer") or 0)
    policy = raw.get("deployment_branch_policy")
    enc = quote(name, safe="")
    if not policy:
        env.ref_mode, env.ref_policies = "any", []
    elif policy.get("protected_branches"):
        env.ref_mode, env.ref_policies = "protected", []
    else:
        env.ref_mode = "custom"
        resp = src.get(f"repos/{repo}/environments/{enc}/deployment-branch-policies?per_page=100")
        if resp.ok:
            env.ref_policies = [
                RefPolicy(str(p.get("name", "")), str(p.get("type") or "branch"))
                for p in _list(resp.body, "branch_policies")
            ]
        else:
            unreadable.append(f"deployment branch policies of environment {name!r} (HTTP {resp.status})")
    resp = src.get(f"repos/{repo}/environments/{enc}/deployment_protection_rules")
    if resp.ok:
        env.protection_apps = [
            str((r.get("app") or {}).get("slug") or "app")
            for r in _list(resp.body, "custom_deployment_protection_rules")
            if r.get("enabled", True)
        ]
    else:
        unreadable.append(f"custom protection rules of environment {name!r} (HTTP {resp.status})")
    resp = src.get(f"repos/{repo}/environments/{enc}/secrets?per_page=100")
    if resp.ok:
        env.secrets = [str(s.get("name")) for s in _list(resp.body, "secrets")]
    return env


def _ruleset(src: Source, repo: str, summary: dict[str, Any]) -> Ruleset | None:
    rid = summary.get("id")
    resp = src.get(f"repos/{repo}/rulesets/{rid}")
    if not resp.ok or not isinstance(resp.body, dict):
        return None
    body = resp.body
    ref_name = (body.get("conditions") or {}).get("ref_name") or {}
    bypass = body.get("bypass_actors")
    return Ruleset(
        id=int(rid or 0),
        name=str(body.get("name", "")),
        target=str(body.get("target", "branch")),
        enforcement=str(body.get("enforcement", "disabled")),
        include=[str(x) for x in ref_name.get("include") or []],
        exclude=[str(x) for x in ref_name.get("exclude") or []],
        rules=[r for r in body.get("rules") or [] if isinstance(r, dict)],
        bypass_actors=[b for b in bypass if isinstance(b, dict)] if isinstance(bypass, list) else None,
    )


def branch_protection(src: Source, settings: RepoSettings, branch: str) -> BranchProtection:
    """Classic protection for ``branch`` (cached). Details need admin; fall back to the flag."""
    cached = settings.branch_protection.get(branch)
    if cached is not None:
        return cached
    enc = quote(branch, safe="")
    resp = src.get(f"repos/{settings.repo}/branches/{enc}/protection")
    if resp.ok and isinstance(resp.body, dict):
        reviews = resp.body.get("required_pull_request_reviews") or {}
        allowances = reviews.get("bypass_pull_request_allowances") or {}
        result = BranchProtection(
            protected=True,
            readable=True,
            required_approvals=int(reviews.get("required_approving_review_count") or 0),
            enforce_admins=bool((resp.body.get("enforce_admins") or {}).get("enabled")),
            has_bypass_allowances=any(allowances.get(k) for k in ("users", "teams", "apps")),
        )
    else:
        info = src.get(f"repos/{settings.repo}/branches/{enc}")
        body = info.body if isinstance(info.body, dict) else {}
        # `protected` is also true for ruleset-only branches; `protection.enabled` is the classic flag.
        classic = body.get("protection")
        if isinstance(classic, dict) and "enabled" in classic:
            protected = bool(classic.get("enabled"))
        else:
            protected = bool(body.get("protected"))
        # Not protected: nothing to read. Protected but /protection refused: details unknown.
        readable = not protected
        result = BranchProtection(protected=protected, readable=readable)
        if protected and not readable:
            settings.unreadable.append(f"classic branch protection on {branch!r} (needs admin)")
    settings.branch_protection[branch] = result
    return result


def fetch(src: Source, repo: str) -> RepoSettings:
    resp = src.get(f"repos/{repo}")
    if resp.status == 404:
        raise RepoNotFound(f"{repo}: repository not found (or the token cannot see it)")
    if not resp.ok or not isinstance(resp.body, dict):
        raise RepoNotFound(f"{repo}: cannot read repository (HTTP {resp.status})")
    repo_json = resp.body
    unreadable: list[str] = []
    default_branch = str(repo_json.get("default_branch") or "main")

    environments: dict[str, Environment] | None = {}
    resp = src.get(f"repos/{repo}/environments?per_page=100")
    if resp.ok:
        environments = {}
        for raw in _list(resp.body, "environments"):
            env = _environment(src, repo, raw, unreadable)
            environments[env.name.lower()] = env
    elif resp.status == 404:
        environments = {}  # no environments at all
    else:
        environments = None
        unreadable.append(f"environments (HTTP {resp.status})")

    rulesets: list[Ruleset] | None = []
    resp = src.get(f"repos/{repo}/rulesets?per_page=100&includes_parents=true")
    if resp.ok:
        rulesets = []
        for summary in _list(resp.body, "rulesets"):
            rs = _ruleset(src, repo, summary)
            if rs is None:
                unreadable.append(f"ruleset {summary.get('name')!r}")
            else:
                rulesets.append(rs)
        if any(rs.bypass_actors is None for rs in rulesets):
            unreadable.append("ruleset bypass lists (needs admin)")
    elif resp.status == 404:
        rulesets = []
    else:
        rulesets = None
        unreadable.append(f"rulesets (HTTP {resp.status})")

    repo_secrets: list[str] | None = None
    resp = src.get(f"repos/{repo}/actions/secrets?per_page=100")
    if resp.ok:
        repo_secrets = [str(s.get("name")) for s in _list(resp.body, "secrets")]

    return RepoSettings(
        repo=repo,
        default_branch=default_branch,
        viewer=_viewer(repo_json),
        environments=environments,
        rulesets=rulesets,
        repo_secrets=repo_secrets,
        unreadable=unreadable,
    )
