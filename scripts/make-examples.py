"""Regenerate examples/*.json, the offline demo snapshots used by the README and check.sh."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from conftest import PYPI_OIDC, FakeGitHub, hardened  # noqa: E402

NPM_AND_IMAGE = """
name: npm
on:
  release:
    types: [published]
jobs:
  npm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          registry-url: https://registry.npmjs.org
      - run: npm ci && npm publish --access public
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
  image:
    runs-on: ubuntu-latest
    permissions:
      packages: write
    steps:
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: ghcr.io/acme/widget:latest
"""


def write(gh: FakeGitHub, name: str) -> None:
    data = gh.source().data
    (ROOT / "examples" / name).write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")


risky = FakeGitHub("acme/widget", viewer="admin")
risky.workflow("release.yml", PYPI_OIDC).workflow("npm.yml", NPM_AND_IMAGE)
risky.environment("pypi", reviewers=["maintainer"], secrets=[])
risky.repo_secrets = ["NPM_TOKEN"]
write(risky, "risky.json")

safe = hardened(FakeGitHub("acme/gadget", viewer="admin"))
safe.workflow("release.yml", PYPI_OIDC)
safe.repo_secrets = []
write(safe, "hardened.json")
print("wrote examples/risky.json and examples/hardened.json")
