# Changelog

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
