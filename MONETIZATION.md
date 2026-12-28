# Open-core thesis (draft)

**Viability: 7/10.** Release-pipeline takeover is a board-level supply-chain risk (LiteLLM 1.107.0,
October 2026), security teams already pay for adjacent posture tools, and the question
whocanpublish answers ("can one stolen token release this?") is binary, explainable and easy to
put in an audit report. Risks: GitHub could ship a native check; posture vendors could add one.

## The boundary

| Open source (this repo, MIT) | Paid / hosted (not built) |
|---|---|
| CLI and GitHub Action, every check and verdict | GitHub App that scans **every repo in an org** continuously |
| text / JSON / Markdown output, `--record`/`--replay` | **drift alerts**: someone turned off *Prevent self-review*, added a bypass actor, or a new publish job appeared without an environment |
| single-repo and CI use | org dashboard ranked by verdict, owners, trend over time |
| | evidence exports for SOC 2 / ISO 27001 change-management and SLSA build-track reviews |
| | policy-as-code ("every PyPI job must use OIDC + a tag-only environment with ≥2 reviewers"), enforced on PRs |
| | registry-side checks through customer-granted PyPI/npm org access (trusted-publisher bindings) |

The engine stays the same; the paid tier sells **continuity** (drift over time across hundreds of
repos) and **evidence** (reports an auditor accepts), which a one-shot CLI cannot provide.

## First steps if pursued (each needs Les's approval: accounts, hosting, pricing)

1. `--org ORG` in the open-source CLI (roadmap item) to show the org-wide value for free.
2. A hosted read-only GitHub App prototype on one test org; per-repo pricing in line with
   existing GitHub security apps.
3. Design partners: maintainers of packages with large download counts in the AI/agent ecosystem,
   where a compromised release has the biggest blast radius.
