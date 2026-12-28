from __future__ import annotations

import pytest

from conftest import PYPI_OIDC
from whocanpublish.workflows import WorkflowError, parse_workflow, secret_names


def one(text: str):
    jobs = parse_workflow("w.yml", text)
    assert len(jobs) == 1, jobs
    return jobs[0]


def wf(steps: str, *, job_extra: str = "", top: str = "") -> str:
    return f"""
on: push
{top}
jobs:
  pub:
    runs-on: ubuntu-latest
{job_extra}
    steps:
{steps}
"""


def test_pypi_action_with_oidc_and_environment() -> None:
    job = one(PYPI_OIDC)
    assert job.job_id == "publish"
    assert job.environment == "pypi"
    assert job.oidc is True
    assert job.registries == ["pypi"]
    assert job.methods == ["oidc"]
    assert job.secrets == []
    assert [t.describe() for t in job.triggers] == ["push tag:v*"]
    assert PYPI_OIDC.splitlines()[job.line - 1].strip() == "publish:"


def test_pypi_action_with_password_is_a_secret() -> None:
    job = one(wf("      - uses: pypa/gh-action-pypi-publish@v1\n        with:\n          password: ${{ secrets.PYPI_API_TOKEN }}"))
    assert job.methods == ["secret"]
    assert job.secrets == ["PYPI_API_TOKEN"]
    assert job.environment is None


def test_twine_with_env_secret_and_bracket_syntax() -> None:
    job = one(wf("      - run: twine upload dist/*\n        env:\n          TWINE_PASSWORD: ${{ secrets['PYPI_TOKEN'] }}"))
    assert (job.registries, job.methods, job.secrets) == (["pypi"], ["secret"], ["PYPI_TOKEN"])


def test_npm_publish_token_from_job_env_and_dry_run_ignored() -> None:
    job = one(wf(
        "      - run: npm publish --dry-run\n      - run: npm publish --access public",
        job_extra="    env:\n      NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}",
    ))
    assert len(job.steps) == 1 and job.steps[0].index == 1
    assert job.secrets == ["NPM_TOKEN"]


def test_dry_run_only_is_not_a_publish_job() -> None:
    assert parse_workflow("w.yml", wf("      - run: npm publish --dry-run")) == []


def test_npm_oidc_via_workflow_level_permissions() -> None:
    job = one(wf("      - run: pnpm publish --provenance", top="permissions:\n  id-token: write\n  contents: read"))
    assert job.oidc and job.methods == ["oidc"]


def test_job_permissions_override_workflow_permissions() -> None:
    job = one(wf("      - run: cargo publish", top="permissions: write-all",
                 job_extra="    permissions:\n      contents: read"))
    assert job.oidc is False
    assert job.methods == ["unknown"]


def test_docker_push_uses_login_secrets_and_push_false_is_ignored() -> None:
    steps = (
        "      - uses: docker/login-action@v3\n        with:\n          username: me\n          password: ${{ secrets.DOCKERHUB_TOKEN }}\n"
        "      - uses: docker/build-push-action@v6\n        with:\n          push: false\n"
        "      - uses: docker/build-push-action@v6\n        with:\n          push: ${{ github.event_name != 'pull_request' }}"
    )
    job = one(wf(steps))
    assert len(job.steps) == 1
    assert (job.registries, job.secrets) == (["container"], ["DOCKERHUB_TOKEN"])


def test_ghcr_with_github_token_is_direct() -> None:
    steps = (
        "      - uses: docker/login-action@v3\n        with:\n          registry: ghcr.io\n          password: ${{ secrets.GITHUB_TOKEN }}\n"
        "      - uses: docker/build-push-action@v6\n        with:\n          push: true"
    )
    assert one(wf(steps)).methods == ["github-token"]


def test_github_release_steps() -> None:
    job = one(wf("      - run: gh release create v1 dist/*\n      - uses: softprops/action-gh-release@v2"))
    assert job.methods == ["github-token"]
    assert len(job.steps) == 2


def test_comments_and_unrelated_commands_do_not_match() -> None:
    text = wf("      - run: |\n          # npm publish happens in release.yml\n          echo 'twine upload is not run here' > notes\n          npm run build")
    jobs = parse_workflow("w.yml", text)
    # The echo line contains the words but not as a command; only a command boundary counts.
    assert jobs == []


@pytest.mark.parametrize("cmd,registry", [
    ("uv publish", "pypi"), ("poetry publish --build", "pypi"), ("hatch publish", "pypi"),
    ("yarn npm publish", "npm"), ("npx changeset publish", "npm"), ("npx semantic-release", "npm"),
    ("gem push pkg/*.gem", "rubygems"), ("dotnet nuget push out/*.nupkg", "nuget"),
    ("npx jsr publish", "jsr"), ("docker buildx build . --push -t x", "container"),
    ("npx @vscode/vsce publish", "vscode-marketplace"), ("npx ovsx publish", "open-vsx"),
    ("mvn -B deploy", "maven"), ("./gradlew publishToSonatype", "maven"), ("goreleaser release --clean", "github-release"),
    ("make && cargo publish", "crates.io"),
])
def test_run_rules(cmd: str, registry: str) -> None:
    assert one(wf(f"      - run: {cmd}")).registries == [registry]


def test_environment_forms() -> None:
    assert one(wf("      - run: uv publish", job_extra="    environment: release")).environment == "release"
    job = one(wf("      - run: uv publish", job_extra="    environment: ${{ inputs.target }}"))
    assert job.environment_dynamic


def test_triggers_list_and_string_forms() -> None:
    text = "on: [push, workflow_dispatch]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: uv publish\n"
    assert [t.event for t in one(text).triggers] == ["push", "workflow_dispatch"]
    text = "'on': release\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: uv publish\n"
    assert [t.event for t in one(text).triggers] == ["release"]


def test_invalid_yaml_raises() -> None:
    with pytest.raises(WorkflowError):
        parse_workflow("bad.yml", "jobs: [unclosed")


def test_non_mapping_documents_are_ignored() -> None:
    assert parse_workflow("x.yml", "- just\n- a list\n") == []
    assert parse_workflow("x.yml", "on: push\njobs: nope\n") == []


def test_secret_names_skips_github_token() -> None:
    assert secret_names({"a": "${{ secrets.GITHUB_TOKEN }} ${{ secrets.X }}", "b": ["${{secrets.Y}}"]}) == {"X", "Y"}


def test_job_env_overrides_workflow_env_and_cache_tokens_are_not_credentials() -> None:
    # Shape of a real release workflow: a build-cache secret exported workflow-wide,
    # blanked by the publish job, which publishes with OIDC.
    text = """
on: push
env:
  TURBO_TOKEN: ${{ github.ref == 'refs/heads/main' && secrets.TURBO_TOKEN || '' }}
  CODECOV_TOKEN: ${{ secrets.CODECOV_TOKEN }}
jobs:
  publish:
    runs-on: ubuntu-latest
    env:
      TURBO_TOKEN: ""
    permissions:
      id-token: write
    steps:
      - uses: actions/setup-node@v4
        with:
          registry-url: https://registry.npmjs.org
      - run: npm publish pkg.tgz --access=public
"""
    job = one(text)
    assert job.secrets == [] and job.methods == ["oidc"]


def test_registry_named_secret_in_workflow_env_counts() -> None:
    text = "on: push\nenv:\n  TOKEN: ${{ secrets.NPM_PUBLISH_TOKEN }}\njobs:\n  p:\n    runs-on: x\n    steps:\n      - run: npm publish\n"
    assert one(text).secrets == ["NPM_PUBLISH_TOKEN"]


def test_known_credential_variable_counts_whatever_the_secret_name() -> None:
    text = "on: push\njobs:\n  p:\n    runs-on: x\n    env:\n      CARGO_REGISTRY_TOKEN: ${{ secrets.CRATES }}\n    steps:\n      - run: cargo publish\n"
    assert one(text).secrets == ["CRATES"]
    text = "on: push\njobs:\n  p:\n    runs-on: x\n    env:\n      SENTRY_AUTH: ${{ secrets.SENTRY }}\n    steps:\n      - run: cargo publish\n"
    assert one(text).secrets == []


@pytest.mark.parametrize("run,env,perm,registry,secrets", [
    ("scripts/publish", "TWINE_USERNAME: __token__\n          TWINE_PASSWORD: ${{ secrets.PYPI_TOKEN }}", False, "pypi", ["PYPI_TOKEN"]),
    ("bash ./bin/publish-pypi", "", True, "pypi", []),
    ('bash "${RUNNER_TEMP}/acme-publish-npm"', "", True, "npm", []),
    ("node scripts/publish-packages.mts '{}'", "", True, "npm", []),
    ("./tools/publish.sh", "NODE_AUTH_TOKEN: ${{ secrets.TOKEN }}", False, "npm", ["TOKEN"]),
])
def test_publish_scripts(run: str, env: str, perm: bool, registry: str, secrets: list[str]) -> None:
    step = f"      - run: {run}\n" + (f"        env:\n          {env}\n" if env else "")
    job = one(wf(step, job_extra="    permissions:\n      id-token: write" if perm else ""))
    assert job.registries == [registry]
    assert job.secrets == secrets
    assert job.methods == (["secret"] if secrets else ["oidc"])


def test_publish_script_without_any_credential_is_a_rehearsal() -> None:
    assert parse_workflow("ci.yml", wf('      - run: node scripts/steady/publish.mts "$staged" "$staged-published"')) == []
    assert parse_workflow("ci.yml", wf("      - run: echo publish done")) == []


def test_ghcr_login_with_github_token_stays_direct_even_with_id_token() -> None:
    steps = (
        "      - uses: docker/login-action@v3\n        with:\n          password: ${{ secrets.GITHUB_TOKEN }}\n"
        "      - uses: docker/build-push-action@v6\n        with:\n          push: true"
    )
    assert one(wf(steps, job_extra="    permissions:\n      id-token: write\n      packages: write")).methods == ["github-token"]


def test_test_index_and_unknown_or_test_scripts_are_not_releases() -> None:
    perm = "    permissions:\n      id-token: write"
    testpypi = "      - uses: pypa/gh-action-pypi-publish@v1\n        with:\n          repository-url: https://test.pypi.org/legacy/"
    assert parse_workflow("w.yml", wf(testpypi, job_extra=perm)) == []
    assert parse_workflow("w.yml", wf("      - run: uv publish --index testpypi", job_extra=perm)) == []
    assert parse_workflow("w.yml", wf("      - run: uv run scripts/publish_test_inventory.py publish", job_extra=perm)) == []
    assert parse_workflow("w.yml", wf("      - run: uv run scripts/publish/test_publish.py all", job_extra=perm)) == []
    assert parse_workflow("w.yml", wf("      - run: scripts/publish-report.sh", job_extra=perm)) == []
