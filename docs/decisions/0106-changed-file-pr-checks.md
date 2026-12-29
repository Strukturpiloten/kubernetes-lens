# ADR 0106: Changed-file checks for ordinary pull requests

Status: Accepted. Amends ADRs 0001, 0028 and 0102 for the local validation required for ordinary PRs.

## Decision

Require the applicable formatting, lint and whitespace checks on changed files after the final
edit and before committing or opening or updating an ordinary PR. Local tests, the local planner
and the complete local gate remain available as optional feedback. Documentation-only local
checks, including agent guidance, need neither Rust compilation nor container tooling.

Trusted hosted job selection, `Required CI`, protected queue admission, independent review, and
explicit task and release qualification retain their requirements. The evaluation of native or
runtime evidence still follows its own acceptance contract. The final complete gate in
[ADR 0005](0005-native-networking-relations.md#migration-and-limits) remains required for its
task-specific networking qualification. Ordinary networking PRs follow the changed-file policy above.

Apply the [owner's standing authorization and designated Integration writer](../../AGENTS.md#verification-and-authorization)
to ordinary engineering, recovery, release preparation and eligible protected merges. The owner
retains reserved release, deployment and protection decisions. KubernetesLens release procedures
continue to require the [separate release approvals and exact candidate checks](../releasing.md).
