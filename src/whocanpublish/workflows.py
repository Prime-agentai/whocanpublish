"""Find the jobs in GitHub Actions workflow files that publish something.

A *publish job* is a job with at least one step that pushes an artifact to a
registry (PyPI, npm, crates.io, a container registry, a GitHub Release, ...).
For each one we record how it authenticates, because that decides which
GitHub settings actually stand between a stolen token and a release.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

SECRET_REF = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)|secrets\[\s*['\"]([^'\"]+)['\"]\s*\]")
EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)
GITHUB_TOKEN_NAMES = {"GITHUB_TOKEN"}

# Registries where the publisher can authenticate with a short-lived OIDC token
# (trusted publishing) instead of a stored secret.
OIDC_REGISTRIES = {"pypi", "npm", "crates.io", "rubygems", "jsr", "nuget"}


@dataclass(frozen=True)
class UsesRule:
    prefix: str
    registry: str
    # ``with`` input that must be truthy for the step to publish (None = always).
    requires_input: str | None = None
    # ``with`` inputs that carry a registry credential.
    credential_inputs: tuple[str, ...] = ()
    oidc_capable: bool = False


@dataclass(frozen=True)
class RunRule:
    pattern: re.Pattern[str]
    registry: str


USES_RULES: tuple[UsesRule, ...] = (
    UsesRule("pypa/gh-action-pypi-publish", "pypi", None, ("password",), True),
    UsesRule("docker/build-push-action", "container", "push"),
    UsesRule("redhat-actions/push-to-registry", "container", None, ("password",)),
    UsesRule("changesets/action", "npm", "publish", (), True),
    UsesRule("js-devtools/npm-publish", "npm", None, ("token",), True),
    UsesRule("rubygems/release-gem", "rubygems", None, (), True),
    UsesRule("haaleo/publish-vscode-extension", "vscode-marketplace", None, ("pat",)),
    UsesRule("softprops/action-gh-release", "github-release", None, ("token",)),
    UsesRule("ncipollo/release-action", "github-release", None, ("token",)),
    UsesRule("goreleaser/goreleaser-action", "github-release"),
    UsesRule("svenstaro/upload-release-action", "github-release", None, ("repo_token",)),
    UsesRule("actions/create-release", "github-release"),
)

_W = r"(?:^|[\s;&|(`])"  # command boundary: start of line or after a shell separator
RUN_RULES: tuple[RunRule, ...] = tuple(
    RunRule(re.compile(_W + pat, re.M), reg)
    for pat, reg in (
        (r"twine\s+upload\b", "pypi"),
        (r"uv\s+publish\b", "pypi"),
        (r"poetry\s+publish\b", "pypi"),
        (r"hatch\s+publish\b", "pypi"),
        (r"flit\s+publish\b", "pypi"),
        (r"pdm\s+publish\b", "pypi"),
        (r"(?:npm|pnpm|bun)\s+publish\b", "npm"),
        (r"yarn\s+(?:npm\s+)?publish\b", "npm"),
        (r"(?:npx\s+(?:-y\s+)?)?changeset\s+publish\b", "npm"),
        (r"(?:npx\s+(?:-y\s+)?)?semantic-release\b", "npm"),
        (r"cargo\s+publish\b", "crates.io"),
        (r"gem\s+push\b", "rubygems"),
        (r"(?:npx\s+(?:-y\s+)?)?jsr\s+publish\b|deno\s+publish\b", "jsr"),
        (r"(?:dotnet\s+)?nuget\s+push\b", "nuget"),
        (r"docker\s+(?:image\s+)?push\b|docker\s+buildx\s+build\b[^\n]*--push\b|podman\s+push\b", "container"),
        (r"helm\s+push\b", "container"),
        (r"gh\s+release\s+(?:create|upload)\b", "github-release"),
        (r"goreleaser\s+release\b", "github-release"),
        (r"(?:npx\s+(?:-y\s+)?)?(?:@vscode/)?vsce\s+publish\b", "vscode-marketplace"),
        (r"(?:npx\s+(?:-y\s+)?)?ovsx\s+publish\b", "open-vsx"),
        (r"mvn\b[^\n]*\bdeploy\b", "maven"),
        (r"\./gradlew\b[^\n]*\bpublish\w*\b|gradle\b[^\n]*\bpublish\w*\b", "maven"),
    )
)
DRY_RUN = re.compile(r"--dry-run\b")


@dataclass(frozen=True)
class PublishStep:
    index: int
    label: str
    registry: str
    method: str  # "oidc" | "secret" | "github-token" | "unknown"
    secrets: tuple[str, ...]
    evidence: str


@dataclass(frozen=True)
class Trigger:
    event: str
    filters: tuple[str, ...] = ()

    def describe(self) -> str:
        return f"{self.event} {', '.join(self.filters)}".strip()


@dataclass
class PublishJob:
    workflow: str
    job_id: str
    line: int
    environment: str | None
    environment_dynamic: bool
    oidc: bool
    triggers: tuple[Trigger, ...]
    steps: list[PublishStep] = field(default_factory=list)

    @property
    def ref(self) -> str:
        return f"{self.workflow} › {self.job_id}"

    @property
    def registries(self) -> list[str]:
        return sorted({s.registry for s in self.steps})

    @property
    def secrets(self) -> list[str]:
        return sorted({name for s in self.steps for name in s.secrets})

    @property
    def methods(self) -> list[str]:
        return sorted({s.method for s in self.steps})


class WorkflowError(ValueError):
    pass


def secret_names(value: Any) -> set[str]:
    """Every ``secrets.X`` referenced anywhere inside ``value`` (GITHUB_TOKEN excluded)."""
    found: set[str] = set()
    for text in _strings(value):
        for match in SECRET_REF.finditer(text):
            name = match.group(1) or match.group(2)
            if name and name.upper() not in GITHUB_TOKEN_NAMES:
                found.add(name)
    return found


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for k, v in value.items():
            out.extend(_strings(k))
            out.extend(_strings(v))
        return out
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in ("", "false", "0", "no"):
        return False
    return True  # "true", or an expression that may evaluate to true


def _triggers(on: Any) -> tuple[Trigger, ...]:
    if isinstance(on, str):
        return (Trigger(on),)
    if isinstance(on, list):
        return tuple(Trigger(str(e)) for e in on)
    if not isinstance(on, dict):
        return ()
    out: list[Trigger] = []
    for event, spec in on.items():
        filters: list[str] = []
        if isinstance(spec, dict):
            for key in ("tags", "branches", "types"):
                vals = spec.get(key)
                if isinstance(vals, list):
                    filters.extend(f"{key[:-1] if key != 'types' else 'type'}:{v}" for v in vals)
                elif isinstance(vals, str):
                    filters.append(f"{key}:{vals}")
        out.append(Trigger(str(event), tuple(filters)))
    return tuple(out)


def _id_token_write(perms: Any) -> bool | None:
    """True/False if ``perms`` decides id-token, None if it is absent (inherit)."""
    if perms is None:
        return None
    if isinstance(perms, str):
        return perms.strip() == "write-all"
    if isinstance(perms, dict):
        return str(perms.get("id-token", "none")).strip() == "write"
    return False


def _environment(job: dict[str, Any]) -> tuple[str | None, bool]:
    env = job.get("environment")
    if env is None:
        return None, False
    name = env.get("name") if isinstance(env, dict) else env
    if name is None:
        return None, False
    name = str(name).strip()
    if EXPR.search(name):
        return name, True
    return name, False


def _job_line(text: str, job_id: str) -> int:
    pattern = re.compile(rf"^[ \t]+['\"]?{re.escape(job_id)}['\"]?\s*:", re.M)
    jobs_at = re.search(r"^jobs\s*:", text, re.M)
    start = jobs_at.end() if jobs_at else 0
    match = pattern.search(text, start)
    return text.count("\n", 0, match.start()) + 1 if match else 1


def _step_label(step: dict[str, Any], index: int) -> str:
    if step.get("name"):
        return str(step["name"])
    if step.get("uses"):
        return str(step["uses"])
    run = str(step.get("run", "")).strip().splitlines()
    return run[0][:60] if run else f"step {index + 1}"


def _method(registry: str, secrets: set[str], oidc: bool, oidc_capable: bool) -> str:
    if secrets:
        return "secret"
    if registry == "github-release":
        return "github-token"
    if registry == "container":
        # No stored secret: either GITHUB_TOKEN to ghcr.io, or a cloud role via OIDC.
        return "oidc" if oidc else "github-token"
    if oidc and (oidc_capable or registry in OIDC_REGISTRIES):
        return "oidc"
    return "unknown"


def _publish_steps(job: dict[str, Any], job_env_secrets: set[str], oidc: bool) -> list[PublishStep]:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    # Registry logins earlier in the job (docker/login-action etc.) carry the container credential.
    login_secrets: set[str] = set()
    out: list[PublishStep] = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses", "")).strip()
        uses_l = uses.lower()
        raw_with = step.get("with")
        with_: dict[str, Any] = raw_with if isinstance(raw_with, dict) else {}
        step_env_secrets = secret_names(step.get("env"))
        if uses_l.startswith(("docker/login-action", "redhat-actions/podman-login")):
            login_secrets |= secret_names(with_)
            continue
        if uses_l.startswith("actions/setup-node") and with_.get("registry-url"):
            login_secrets |= step_env_secrets
        label = _step_label(step, index)
        if uses:
            for rule in USES_RULES:
                if not uses_l.startswith(rule.prefix):
                    continue
                if rule.requires_input and not _truthy(with_.get(rule.requires_input)):
                    break
                creds = secret_names({k: with_.get(k) for k in rule.credential_inputs})
                creds |= step_env_secrets | job_env_secrets
                if rule.registry == "container":
                    creds |= login_secrets
                method = _method(rule.registry, creds, oidc, rule.oidc_capable)
                out.append(PublishStep(index, label, rule.registry, method, tuple(sorted(creds)), uses))
                break
            continue
        run = step.get("run")
        if not isinstance(run, str):
            continue
        body = "\n".join(line for line in run.splitlines() if not line.lstrip().startswith("#"))
        for run_rule in RUN_RULES:
            match = run_rule.pattern.search(body)
            if not match:
                continue
            line_end = body.find("\n", match.end())
            line = body[match.start(): line_end if line_end != -1 else len(body)]
            if DRY_RUN.search(line):
                continue
            creds = step_env_secrets | job_env_secrets | secret_names(run)
            if run_rule.registry in ("container", "npm"):
                creds |= login_secrets
            method = _method(run_rule.registry, creds, oidc, run_rule.registry in OIDC_REGISTRIES)
            out.append(PublishStep(index, label, run_rule.registry, method, tuple(sorted(creds)), line.strip()[:120]))
            break
    return out


def parse_workflow(name: str, text: str) -> list[PublishJob]:
    """Publish jobs in one workflow file. Raises WorkflowError on unparseable YAML."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as err:
        raise WorkflowError(f"{name}: not valid YAML: {err}") from err
    if not isinstance(doc, dict):
        return []
    # YAML 1.1 reads the bare key `on` as boolean True.
    on = doc.get("on", doc.get(True))
    triggers = _triggers(on)
    wf_oidc = _id_token_write(doc.get("permissions"))
    wf_env_secrets = secret_names(doc.get("env"))
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return []
    found: list[PublishJob] = []
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_oidc = _id_token_write(job.get("permissions"))
        # No `permissions` anywhere: the repo default token never includes id-token: write.
        oidc = bool(job_oidc if job_oidc is not None else wf_oidc)
        env_name, dynamic = _environment(job)
        job_env_secrets = wf_env_secrets | secret_names(job.get("env"))
        steps = _publish_steps(job, job_env_secrets, oidc)
        if not steps:
            continue
        found.append(
            PublishJob(
                workflow=name,
                job_id=str(job_id),
                line=_job_line(text, str(job_id)),
                environment=env_name,
                environment_dynamic=dynamic,
                oidc=oidc,
                triggers=triggers,
                steps=steps,
            )
        )
    return found
