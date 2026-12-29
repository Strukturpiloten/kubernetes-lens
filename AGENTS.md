# Repository guidance for coding agents

Read README.md, docs/architecture.md, docs/decisions/README.md, and relevant accepted ADRs before
changes. Also read API, testing, dependency, release, platform and development policies for your scope.
Use the installed codebase-memory skill for structural exploration, verify index coverage, then an
existing CodeGraph index if available; never create one without authorization. Use rg for literals
and config, and targeted reads as a fallback. Use Context7 for current library/tool documentation.

## Boundaries

KubernetesLens owns native Kubernetes formats and cannot depend on BoxFerry product crates. The
unpublished implementation exports the reviewed native APIs and claims no unexecuted native
conformance. Implement native code
originally; never copy or mechanically translate external oracle implementations. Record oracle
version, command, provenance, license and redistribution status when later evidence is introduced.
Treat input as fallible, retain source evidence and explicit versions, redact protected values by
default, and never silently discard configuration. Do not apply output or mutate runtime resources
unless a separate explicit task authorizes disposable conformance testing.

Rust 2024, MSRV 1.98.1. Start repository-owned YAML with `---`. Pin Actions to full SHAs with exact
release comments. Initial canonical BoxFerry automation refs use full SHAs with the honest
`automation-v1 interface v1` comment under ADR 0102 until infrastructure release tags exist.
Keep Cargo and npm locks, Renovate extraction/overlap/replacement and effective
rule-order tests current with every pin change. Preserve the existing license and unrelated work.
Shared devcontainer tools and Kubernetes pins belong to BoxFerry; do not create duplicate inventories.

## Verification and authorization

Before committing or opening or updating an ordinary PR, run the applicable formatting, lint and
whitespace checks on the changed files after the final edit. See [local checks](docs/testing.md#local-validation-before-a-pull-request).
Local tests and full local CI are optional for ordinary PRs. Documentation-only changes, including
agent guidance, require neither Rust compilation nor container tooling for local validation.
Explicit task qualification and release checks still apply. A check-only verifier never edits
tracked files. Run at most one complete or heavy gate across the workspace at a time.

An owner assignment for implementation or maintenance covers routine engineering, troubleshooting
and CI recovery, safe Git and worktree operations and cleanup, relevant issues and PRs, ordinary
release preparation, and eligible protected merges within scope. The grant covers existing
automatic website or documentation publication triggered by an eligible protected merge.
Task-specific limits, required reviews, checks, approvals and role permissions govern every action.

The Architect reviews the actual diff and evidence and normally escalates reserved decisions to
the owner: deliberate product or image releases, manual deployments, deployment behavior changes,
bypasses or changes to protections, administrative settings or security controls, major out-of-scope
commitments, irreversible loss of unique work, and access only the owner can provide.

The Architect designates one Integration writer per task for Git, GitHub, and worktree writes. Use the
checked-in `integration_worker` profile and follow the shared
[Integration and protected merge rules](docs/development/orca-agents.md#integration-and-protected-merges)
for any substitution. Other roles retain their assigned permissions and Git and GitHub write
restrictions.

The Integration writer uses the issue branch, preserves unrelated work, stages explicit paths,
and checks the exact diff and evidence before committing, pushing or updating the PR. Before an
eligible protected merge, verify that the independently reviewed head is current, hosted `Required CI`
and all other required checks and approvals have passed, and the protected queue requirements are
met. Use the normal protected route with an exact-head safeguard and never bypass protections.
Synchronize and clean only recorded task worktrees and merged branches after verifying exact inclusion,
cleanliness and preservation of needed data. KubernetesLens release preparation and publication follow
the [release policy](docs/releasing.md).

## Agent delegation

KubernetesLens follows the common BoxFerry and five Lens engineering workflow. Use the local
[agent collaboration guide](docs/development/orca-agents.md) for role and model selection, admission,
worker capacity, handoffs, and cleanup. Apply the KubernetesLens [testing policy](docs/testing.md)
and the product, approval, and infrastructure requirements in this file.

Use the checked-in [Codex configuration](.codex/config.toml) and the six local profiles.

- [`implementation_worker`](.codex/agents/implementation-worker.toml)
- [`integration_worker`](.codex/agents/integration-worker.toml)
- [`presentation_worker`](.codex/agents/presentation-worker.toml)
- [`reviewer`](.codex/agents/reviewer.toml)
- [`specification_researcher`](.codex/agents/specification-researcher.toml)
- [`verifier`](.codex/agents/verifier.toml)

Define the task, repository, checkout, and file ownership before delegation and assign one writer per
checkout. Workers respect hard write boundaries and report files, behavior, focused tests, and
unresolved risks. Reviewers assess original requirements and independent expected behavior. The
Architect coordinates cross-repository work within each assigned scope.

Escalate architecture, native-format semantics, security, migrations, and ambiguous changes that
arise during bounded presentation work to the primary. Presentation inspection of browsers and
APIs is read-only. Presentation changes follow the same local checks and independent review rules.

## Infrastructure changes

Compare local/PR/main/manual/release contracts together and record immutable baseline commits and
all consumers in docs/bootstrap-parity.md. Equivalent definitions must align or have justified linked
follow-ups. Preserve least privilege, exact-candidate evidence, failure propagation, budgets and cleanup.
Keep the interface-1 frontloader stable; tool setup belongs to the selected shared implementation.
Test forwarding behavior rather than byte parity against the moving core bootstrap module.
Dependency admission executes the implementation named by the exact trusted base manifest,
including when the candidate proposes a newer shared automation revision.
Renovate owns every operational pin exactly once. Shared automated integrity, compatibility and
72-hour admission rules replace manual dependency-PR approvals; verified first-party update PRs
are wholly age-exempt. Publication still requires separate maintainer approval.
Preserve historical fixtures and fixed compatibility anchors. The qualified FCOS VM remains
fixed for this overhaul: keep its exact routine-update exclusion and ADR 0101 safety coupling. A passing repository does not prove
workspace rollout. Repository settings follow-up #16 remains visible until an administrator verifies it.
