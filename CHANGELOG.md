# Changelog

## 0.2.0 (2026-12-31)

- Reusable workflows are followed. A caller job with `uses: ./.github/workflows/x.yml` or
  `uses: owner/repo/.github/workflows/x.yml@ref` is expanded into the publish jobs of the callee,
  reported as `caller.yml › job › callee-job` with the **caller's** trigger (before: only
  `workflow_call`), environment and secrets. `secrets:` mappings and `secrets: inherit` are applied,
  so a renamed secret is checked under its real name and an unpassed secret is not counted.
- Before this, a job that only called a reusable workflow in another repository was dropped without a
  word, and a publisher reached through one looked like it had no publish job. A callee that cannot
  be read (private repository, missing file, over the 20 cross-repo reads per scan, nesting deeper
  than 4) is now a note, one line per workflow, saying its publishing is not assessed.
- JSON: `publish_jobs[].reusable` (the callee reference, or null).

## 0.1.0 (2026-12-28)

First release.

- Publish-job detection in workflow files: PyPI, npm, crates.io, RubyGems, NuGet, JSR, container
  registries, VS Code Marketplace / Open VSX, Maven, GitHub Releases, and repo `publish` scripts;
  per step: OIDC, stored secret or `GITHUB_TOKEN`.
- Live settings model (GET only): environments, required reviewers, prevent self-review, admin
  bypass, wait timers, deployment branch and tag policies, custom protection apps, rulesets with
  bypass lists, repository and environment secrets, classic branch protection.
- Per-threat verdicts (`reviewer` token, `writer` token) from three gates: ref, approval, secret path.
- Findings WCP001–WCP012 with the exact fix; text, JSON (`version: 1`) and Markdown output;
  `--fail-on`; `--workflows DIR`; `--ref`; `--record` / `--replay`.
- Composite GitHub Action (`uses: Prime-agentai/whocanpublish@v0.1.0`).
- Measured on 25 public publishers before release; 4 false negatives and 5 false positives found
  there were fixed with regression tests (docs/real-world.md).
