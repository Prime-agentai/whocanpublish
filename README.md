# whocanpublish

**Can one stolen GitHub token publish your package?** `whocanpublish OWNER/REPO` reads your release
workflows *and* the live repository settings that gate them (environments, reviewers, self-review,
admin bypass, deployment branch and tag policies, rulesets, secret scopes) and answers per threat:
`PUBLISHABLE`, `blocked`, or `unknown` with the exact setting that decides it.

[![CI](https://github.com/Prime-agentai/whocanpublish/actions/workflows/ci.yml/badge.svg)](https://github.com/Prime-agentai/whocanpublish/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

In October 2026 LiteLLM 1.107.0 reached PyPI with a credential stealer inside. Its release workflow
had a required approval, and the attacker passed it with a stolen maintainer token. Workflow
linters cannot see that class of gap, because the settings that decide it are not in any file:
whether reviewers may approve their own runs, whether any branch may deploy to the `pypi`
environment, whether a write token may create the `v*` tag that starts a release.

```text
$ whocanpublish acme/widget          # abridged; full: --replay examples/risky.json
release.yml › publish  →  pypi via oidc, environment "pypi"
  triggers   push tag:v*
             reviewer token  write token
  ref gate   OPEN            OPEN          environment 'pypi' has no deployment branch policy: any branch or tag can deploy
  approval   OPEN            closed        self-review allowed: a reviewer's token (maintainer) approves its own run over the REST API
  verdict    PUBLISHABLE     blocked

npm.yml › npm  →  npm via secret, no environment
  secret     OPEN            OPEN          secret(s) NPM_TOKEN are not environment-scoped: any branch's workflow can read them
  verdict    PUBLISHABLE     PUBLISHABLE

findings
  HIGH   WCP003  environment 'pypi' has no deployment branch policy; a pushed branch with an edited workflow can deploy to it
               fix  Settings → Environments → pypi → Deployment branches and tags → Selected, allow only your release tag pattern (e.g. `v*`).
  MEDIUM WCP005  environment 'pypi': reviewers can approve their own runs, so one reviewer's stolen token both starts and approves a release
               fix  Turn on 'Prevent self-review' for 'pypi' and keep at least two reviewers.
  ...
```

On 25 widely used PyPI/npm/crates.io publishers (15 from the AI/agent/MCP ecosystem), **a stolen
reviewer token was blocked in 0 of 23**: publishable in 13, and in the other 10 the answer hinged on
settings only an admin can read. Details and method in [docs/real-world.md](docs/real-world.md).

## Quickstart (30 seconds)

Offline, on the bundled example snapshots (no token, no network):

```bash
git clone https://github.com/Prime-agentai/whocanpublish && cd whocanpublish
uv run --no-project --with pyyaml env PYTHONPATH=src python -m whocanpublish --replay examples/risky.json acme/widget
uv run --no-project --with pyyaml env PYTHONPATH=src python -m whocanpublish --replay examples/hardened.json acme/gadget
```

On your own repository (uses `GH_TOKEN`, `GITHUB_TOKEN`, or your `gh` login; read-only GET calls):

```bash
uvx --from git+https://github.com/Prime-agentai/whocanpublish whocanpublish your-org/your-repo
```

To keep it on PATH: `uv tool install git+https://github.com/Prime-agentai/whocanpublish`.
Run it with an **admin** token for a complete answer: ruleset bypass lists and secret scopes are
only visible to admins, and are reported as `unknown` (never guessed) without one.

## How it works

```mermaid
flowchart LR
  WF[".github/workflows/*.yml"] --> D["publish-job detector<br/>PyPI · npm · crates.io · RubyGems · NuGet · JSR<br/>containers · VS Code · Maven · release scripts"]
  API["GitHub REST (GET only)<br/>environments · branch policies · protection apps<br/>rulesets · secrets · branch protection"] --> S[settings model]
  D --> J{join each publish job<br/>to its environment}
  S --> J
  J --> G1["ref gate<br/>can the token get its code<br/>onto a ref the env accepts?"]
  J --> G2["approval gate<br/>does a second human<br/>have to click?"]
  J --> G3["secret path<br/>is the credential readable<br/>without the env?"]
  G1 & G2 & G3 --> V["verdict per threat<br/>+ findings with the fix"]
```

A release needs three things: the attacker's code running in the publish job's context (**ref
gate**), the deployment approved (**approval gate**), and the registry credential. A stored secret
that is not environment-scoped skips the first two (**secret path**): any workflow on any branch
can read it.

**Threats** (both are "one stolen token, nobody else involved"):

| threat | can | cannot |
|---|---|---|
| `reviewer` | push branches and tags, dispatch workflows, approve deployments over the REST API | change settings |
| `writer` | push branches and tags, dispatch workflows | approve deployments |

An admin token can rewrite every setting, so no repository setting stops it; that is stated in
every report rather than scored.

## Findings

| id | severity | what | fix |
|---|---|---|---|
| WCP001 | high | publish job has no `environment:` | add one, with reviewers and a tag-only policy |
| WCP002 | high | job names an environment that does not exist (first run creates it **unprotected**) | create it now |
| WCP003 | high | environment has no deployment branch policy | allow only your release tags |
| WCP004 | high / low | no required reviewers or protection app (low if the accepted refs need code review) | add reviewers |
| WCP005 | medium | reviewers can approve their own runs | turn on *Prevent self-review* |
| WCP006 | medium | admins can bypass the environment's rules | untick *Allow administrators to bypass* |
| WCP007 | high | environment accepts tags `v*` but no tag ruleset restricts creating them | tag ruleset with *Restrict creations* |
| WCP008 | medium | environment accepts a branch a write token can self-merge into | require an approving review |
| WCP009 | high / info | publish secret is a repository/org secret (info: cannot tell without admin) | move it into the environment |
| WCP010 | medium | long-lived registry token where trusted publishing (OIDC) exists | switch to trusted publishing |
| WCP011 | info | environment name is an expression | use a literal name for publish jobs |
| WCP012 | info | GitHub Releases / ghcr.io via `GITHUB_TOKEN`: a write token can do this directly | attestations, immutable releases |

Exit code: `1` if a finding at or above `--fail-on` (default `high`) exists, `2` on usage or API
errors, else `0`.

## Use it in CI

```yaml
# .github/workflows/release-posture.yml
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  whocanpublish:
    runs-on: ubuntu-latest
    steps:
      - uses: Prime-agentai/whocanpublish@v0.2.0
        with:
          fail-on: high
          # token: ${{ secrets.ADMIN_READ_TOKEN }}  # optional: reveals bypass lists and secret scopes
```

The action writes a Markdown table to the job summary and fails on findings at or above `fail-on`.

## Options

| flag | |
|---|---|
| `--format text\|json\|markdown` | JSON is versioned (`"version": 1`); Markdown is for `$GITHUB_STEP_SUMMARY` |
| `--fail-on high\|medium\|low\|never` | exit-code threshold |
| `--workflows DIR` | check local workflow files (e.g. a PR's) against the live settings |
| `--ref REF` | read workflows from another branch or tag |
| `--record FILE` / `--replay FILE` | save every API response; re-run offline from it (great for bug reports) |

## How it compares

| | reads workflow files | reads live settings | joins them into a per-threat verdict |
|---|---|---|---|
| [zizmor](https://github.com/zizmorcore/zizmor) | yes (40+ audits, e.g. `use-trusted-publishing`, `secrets-outside-env`) | no | no |
| [legitify](https://github.com/Legit-Labs/legitify) | no | yes (org/repo posture; no environment checks) | no |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | yes | branch protection, review history | no |
| [release-gate](https://github.com/Kludex/release-gate) | — | — | a protection app that *closes* the approval gate with a passkey |
| **whocanpublish** | publish jobs only | environments, rulesets, secrets, protection | **yes** |

Use zizmor for workflow-file hygiene and whocanpublish for "who can actually release this". They
complement each other.

## Limits

* Registry-side trusted-publisher bindings (is PyPI pinned to your environment?) are not public;
  the report says what the GitHub side allows.
* Ruleset bypass lists, secret lists and classic branch protection details need an admin token.
* Publish detection covers the common actions, CLIs and `publish` scripts; a release done by a tool
  it does not know is not seen. `--record` a run and open an issue with the file.
* Reusable workflows are followed (`uses: ./.github/workflows/x.yml` and `owner/repo/.github/workflows/x.yml@ref`,
  up to 4 levels, 20 cross-repo reads per scan): the publish job is reported in the caller's context with the
  caller's trigger and secret mapping. A callee that cannot be read (private repository, missing file) is
  listed as not assessed, never silently skipped.

## Roadmap

- [ ] `--org ORG`: scan every repository in an organization, ranked by verdict
- [ ] PyPI/npm trusted-publisher check where the registry exposes it
- [ ] SARIF output for code scanning
- [ ] `--fix` that prints the exact `gh api` calls to apply each fix (never runs them)

## License

MIT. Built by [Prime-agentai](https://github.com/Prime-agentai).
