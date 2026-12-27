# Contributing

Read [AGENTS.md](AGENTS.md), architecture, decisions, and the policies relevant to your change.
Keep KubernetesLens independent and make support claims match recorded evidence. Implement native
code originally rather than translating or copying external implementations.

Run the applicable [changed-file checks](docs/testing.md#local-validation-before-a-pull-request)
after the final edit and before committing or opening or updating an ordinary PR. Local tests and
full local CI are optional for ordinary PRs. Documentation-only local checks need neither Rust
compilation nor container tooling. Follow [AGENTS.md](AGENTS.md#verification-and-authorization)
for the designated Integration writer and protected admission. Record regressions, relevant
documentation and dependency pin ownership in the same change.
Keep bootstrap work under #6 and native implementation under #7.
