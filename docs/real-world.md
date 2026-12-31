# whocanpublish on real repositories

Run on 2026-12-28 with whocanpublish 0.1.0 against the live GitHub API, with an ordinary token that
has **read** access only to the third-party repositories (so ruleset bypass lists and secret scopes
are unreadable there and show up as `unknown`, never as a guess).

Per-repository verdicts for third-party projects are deliberately **not published here**. Every
input is public, but a list of "these packages can be released with one stolen token" helps an
attacker more than a maintainer. Maintainers can get their own verdict in ten seconds with
`whocanpublish OWNER/REPO`. The numbers below are aggregates.

## Corpus

25 widely used repositories that release from GitHub Actions to PyPI, npm, crates.io or Docker
Hub; 15 of them are in the AI / agent / MCP ecosystem (SDKs, agent frameworks, MCP servers and
tooling), the rest are general Python, JavaScript and Rust staples.

| | count |
|---|---|
| repositories scanned | 25 |
| with at least one gated publish job (not GitHub-token-only) | 23 |
| publish jobs found | 50 (+10 that only create GitHub Releases or push to ghcr.io with `GITHUB_TOKEN`) |
| jobs using OIDC trusted publishing / a stored secret | 31 / 19 |
| publish jobs with no `environment:` at all | 15 |

The 2 repositories with no gated publish job: one has no publishing workflow, the other publishes
through a mechanism its 42 workflow files do not show.

## Verdicts (per repository, worst publish job wins)

| threat | PUBLISHABLE | blocked | unknown |
|---|---|---|---|
| stolen token of a required **reviewer** | **13** | **0** | 10 |
| stolen token of a **write** collaborator | 8 | 12 | 3 |

**No repository in the corpus blocks a reviewer's stolen token.** In 13 it publishes outright; the
other 10 depend on a ruleset bypass list or a secret's scope that only an admin can read. That is
the LiteLLM 1.107.0 shape (October 2026): the release needed an approval, and the stolen
maintainer token supplied it.

## What the findings were (number of repositories)

| id | severity | finding | repos |
|---|---|---|---|
| WCP003 | high | environment has no deployment branch policy: a pushed branch with an edited workflow can deploy | 11 |
| WCP005 | medium | reviewers can approve their own runs | 9 |
| WCP006 | medium | admins can bypass the environment's protection rules | 7 |
| WCP004 | high | environment has no reviewers and nothing else waits for a human | 5 |
| WCP004 | low | no reviewers, but the accepted refs need code review | 7 |
| WCP001 | high | publish job has no environment at all | 3 |
| WCP010 | medium | long-lived registry token where trusted publishing exists | 3 |
| WCP008 | medium | environment accepts a branch a write token can self-merge into | 1 |
| WCP009 | info | cannot tell whether the publish secret is environment-scoped (needs admin) | 3 |

One repository attaches a custom deployment protection app to its release environment: its three
package jobs (PyPI ×2, crates.io) come out `blocked` for both threats, which is the point of such
apps. Its overall verdict is still `unknown`, because a separate container job picks its
environment with an expression.

## Our own repositories

All 22 non-archived Prime-agentai repositories were scanned with an admin token: 21 have no
publishing workflow (we release with `gh release` from a workstation). The one hit is our fork of
an upstream project, whose npm release job has no environment (WCP001). Actions runs in forks
only when enabled, and the finding belongs to the upstream workflow; it is listed here because the
tool found it, not hidden.

## Accuracy work before release (each now has a regression test)

The live run found these, and they were fixed before 0.1.0 was tagged:

* **4 missed publishers (false negatives).** Several SDK repositories publish through a repo script
  (`scripts/publish`, `bin/publish-pypi`, `"$RUNNER_TEMP/…-publish-npm"`, `publish-packages.mts`)
  rather than an inline `twine`/`npm` command. A script is now counted when its name or its
  credential variables say which registry it targets **and** the job holds a credential or
  `id-token: write` (a credential-less "publish" script is a CI rehearsal).
* **1 wrong credential (false positive).** A workflow-wide `TURBO_TOKEN` build-cache secret, which
  the publish job also blanked, was reported as the npm credential of an OIDC job. Env is now merged
  by key (step over job over workflow), and an inherited secret only counts if the registry's tooling
  reads that variable or the secret is named for a registry.
* **4 jobs that are not releases (false positives).** TestPyPI rehearsals, a `publish_test_inventory`
  script and a reporting script. Steps aimed at a test index and scripts that cannot be tied to a
  registry are no longer publish jobs.
* **1 overstated finding.** "Nothing waits for a human" (WCP004) fired on environments that only
  accept a branch requiring an approving review. It is now `low` with accurate wording when the ref
  gate needs a second human.

Three verdicts were then checked by hand against the raw API responses (environment protection
rules, deployment branch policy, protection apps): all three matched.

## What whocanpublish cannot see

* **Registry-side bindings.** A PyPI or npm trusted publisher can be pinned to an environment name;
  neither registry exposes that publicly. If yours is pinned, the environment gates in the report
  are the ones that matter; if it is not, any workflow run under that file name can publish.
* **Admin tokens.** An admin can rewrite environments and rulesets; no repository setting stops
  that. Org-level policies (fine-grained token restrictions, SSO, 2FA) are the control there.
* **Settings an ordinary token cannot read**: ruleset bypass lists, secret lists and classic branch
  protection details need admin. With a read token these are reported as `unknown`.

## 0.2.0: following reusable workflows (2026-12-31)

Found by probing a scratch repository, then replayed against the same recording of the 25 publishers
(no new network calls for the 24 that never call a reusable workflow in another repository):

* **A cross-repository `uses:` job was invisible.** `uses: acme-org/shared/.github/workflows/pypi.yml@v2`
  with `secrets: PYPI_TOKEN: ...` produced no publish job and no warning. It is now fetched and
  assessed, or listed as not assessed.
* **A local callee showed `workflow_call` as its only trigger**, hiding that a tag push starts it. It
  now carries the caller's trigger.
* Against the recording: 22 of 25 repositories produced exactly the same publish jobs as before;
  one (a large ML library) gained 2 publish jobs reached through a nightly caller workflow; the other
  2 differed only by notes about callees the recording does not contain.
* The first version of the notes printed one line per unreadable call, 50 for one CI-heavy repository.
  They are now one line per callee, with a three-line cap and a summary.

Not done: composite actions that publish inside their own `action.yml` are still not read.
