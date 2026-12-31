"""Follow ``uses: <reusable workflow>`` jobs to the publish jobs they run.

A caller job that only says ``uses: ./.github/workflows/publish.yml`` (or
``uses: org/shared/.github/workflows/pypi.yml@v2``) holds no steps, so reading
the caller alone finds no publisher. The callee's environment and secrets are
those of the *calling* repository, and the event that starts it is the caller's,
so each call is expanded into one publish job in the caller's context.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace

from .workflows import (
    PublishJob,
    PublishStep,
    ReusableCall,
    Trigger,
    WorkflowError,
    parse_calls,
    parse_workflow,
)

MAX_DEPTH = 4
MAX_REMOTE_FETCHES = 20  # distinct cross-repo callees read per scan (a CI-heavy repo calls dozens)
LOCAL_PREFIX = "./.github/workflows/"
REMOTE = re.compile(r"^([\w.-]+)/([\w.-]+)/(\.github/workflows/[^@\s]+\.ya?ml)@(\S+)$")

# (owner/repo, path, ref) -> (workflow text, "") or (None, reason)
RemoteFetch = Callable[[str, str, str], tuple[str | None, str]]
SecretMap = dict[str, tuple[str, ...]] | None


def _compose(outer: SecretMap, inner: SecretMap) -> SecretMap:
    """Secrets the nested callee ends up with, in terms of the top-level repo's secrets."""
    if inner is None:
        return outer
    if outer is None:
        return inner
    return {name: tuple(sorted({o for ref in refs for o in outer.get(ref, ())})) for name, refs in inner.items()}


def _remap(step: PublishStep, mapping: SecretMap) -> PublishStep:
    if mapping is None:
        return step
    secrets = tuple(sorted({o for name in step.secrets for o in mapping.get(name, ())}))
    method = "unknown" if step.method == "secret" and not secrets else step.method
    return replace(step, secrets=secrets, method=method)


SHOWN_UNREAD = 3


def _unread_notes(unread: dict[tuple[str, str], list[str]]) -> list[str]:
    """One note per unreadable callee (not per caller); a long tail collapses into one line."""
    notes: list[str] = []
    for (uses, reason), callers in list(unread.items())[:SHOWN_UNREAD]:
        more = f" (and {len(callers) - 1} more call(s))" if len(callers) > 1 else ""
        notes.append(f"{callers[0]}{more} calls {uses}, which could not be read ({reason}); anything it publishes is not assessed")
    rest = list(unread.items())[SHOWN_UNREAD:]
    if rest:
        calls = sum(len(c) for _, c in rest)
        notes.append(f"{calls} more reusable workflow call(s) to {len(rest)} other workflow(s) could not be read; "
                     f"anything they publish is not assessed (first: {rest[0][0][0]})")
    return notes


def collect_jobs(
    files: dict[str, str], fetch_remote: RemoteFetch
) -> tuple[list[PublishJob], list[str]]:
    """Publish jobs for a set of workflow files, reusable-workflow calls expanded.

    Returns the jobs and notes (parse errors, unreadable callees).
    """
    notes: list[str] = []
    direct: dict[str, list[PublishJob]] = {}
    calls: dict[str, list[ReusableCall]] = {}
    for name, text in sorted(files.items()):
        try:
            direct[name] = parse_workflow(name, text)
        except WorkflowError as err:
            notes.append(str(err))
            continue
        calls[name] = parse_calls(name, text)

    called_locally: set[str] = set()
    # Files some other workflow calls: their own calls run only through those callers.
    callees = {c.uses[len(LOCAL_PREFIX):] for cs in calls.values() for c in cs
               if c.uses.startswith(LOCAL_PREFIX) and c.uses[len(LOCAL_PREFIX):] != c.workflow}
    cache: dict[tuple[str, str, str], tuple[str | None, str]] = {}
    expanded: list[PublishJob] = []
    unread: dict[tuple[str, str], list[str]] = {}  # (uses, reason) -> callers

    def expand(call: ReusableCall, top: ReusableCall, mapping: SecretMap, chain: tuple[str, ...]) -> None:
        label = call.uses
        text: str | None
        if call.uses.startswith(LOCAL_PREFIX):
            label = call.uses[len(LOCAL_PREFIX):]
            text = files.get(label)
            reason = "no such file in the workflow directory"
            if text is not None:
                called_locally.add(label)
        elif (m := REMOTE.match(call.uses)) is not None:
            key = (f"{m.group(1)}/{m.group(2)}", m.group(3), m.group(4))
            if key not in cache:
                cache[key] = fetch_remote(*key) if len(cache) < MAX_REMOTE_FETCHES else (None, "fetch limit reached")
            text, reason = cache[key]
        else:
            text, reason = None, "not a reusable workflow path"
        where = f"{top.workflow} › {top.job_id}"
        if text is None:
            unread.setdefault((call.uses, reason), []).append(where)
            return
        if call.uses in chain or len(chain) >= MAX_DEPTH:
            notes.append(f"{where}: reusable workflow calls nest too deeply or loop at {call.uses}; not followed further")
            return
        try:
            jobs = parse_workflow(label, text)
        except WorkflowError as err:
            notes.append(f"{where} calls {call.uses}: {err}")
            return
        for job in jobs:
            expanded.append(replace(
                job,
                workflow=top.workflow,
                job_id=f"{top.job_id} › {job.job_id}",
                line=top.line,
                triggers=top.triggers,
                steps=[_remap(s, mapping) for s in job.steps],
                reusable=call.uses,
            ))
        for nested in parse_calls(label, text):
            expand(nested, top, _compose(mapping, nested.secrets), (*chain, call.uses))

    for name in sorted(calls):
        for call in calls[name]:
            if name in callees and all(t.event == "workflow_call" for t in call.triggers):
                continue
            expand(call, call, call.secrets, ())

    notes.extend(_unread_notes(unread))
    out: list[PublishJob] = []
    for name, jobs in direct.items():
        for job in jobs:
            if name in called_locally:
                # Run only through its callers (reported below) unless it also has its own events.
                own = tuple(t for t in job.triggers if t.event != "workflow_call")
                if not own:
                    continue
                job = replace(job, triggers=own)
            out.append(job)
    out.extend(expanded)
    return out, list(dict.fromkeys(notes))


__all__ = ["collect_jobs", "RemoteFetch", "Trigger"]
