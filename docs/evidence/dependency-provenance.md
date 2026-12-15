# Dependency provenance before the shared workflow overhaul

Historical snapshot from KubernetesLens baseline
`bb87aff8fab6cbf58c7b52a910f0bbbf3d6953fa`. Version, checksum, license, and source
evidence below is retained for provenance. Operational ownership and manual-review descriptions
reflect that baseline and are superseded by [ADR 0102](../decisions/0102-shared-workflow-adoption.md).
Use the [current dependency policy](../dependency-policy.md) for update behavior.

## Dependency and pin ownership

Foundation dependencies use exact reviewed Cargo pins and locked registry integrity. Cargo.lock is committed, exact dependencies must be
reviewed with license and MSRV evidence, and normal builds use `--locked`. The normal toolchain is
owned by the native `rust-toolchain` manager; MSRV 1.98.1 is a fixed compatibility anchor.
The manifest and Clippy declare the minimum explicitly; local, CI and release-validation MSRV
checks derive it from Cargo metadata or the manifest. Renovate continues to own only the normal
toolchain pin, with Dashboard approval and no automerge; minimum-version changes require review.

The operational Renovate test tool is the official slim OCI artifact in `scripts/renovate-tool.json`,
pinned to an exact version and verified multiarchitecture index digest. There is no local npm product
or operational-tool dependency graph. Its bundled modules are extracted from a disposable, never
started container into ignored `.ci-tools/renovate`; the source image and contained package version
are verified before the actual RE2 suite runs. File-formatting tools still belong to the shared
development environment. The upstream OCI artifact supplies its locked implementation graph;
updates require manual review of its provenance, version/digest pairing and real-engine tests.

Operational pin owners:

| Pin                                  | Sole Renovate manager | Review                                              |
| ------------------------------------ | --------------------- | --------------------------------------------------- |
| Cargo dependencies, when introduced  | `cargo`               | Locked, MSRV and license checks                     |
| Renovate OCI version/index digest    | `custom.regex`        | Manual tool group, Dashboard approval, no automerge |
| Normal Rust toolchain                | `rust-toolchain`      | Separate group, Dashboard approval, no automerge    |
| Action SHA and exact release comment | `github-actions`      | Immutable pin and grouped updates                   |
| Hosted runner label                  | `github-actions`      | Manual runner group and Dashboard approval          |
| Shared tools/policy checkout SHA     | `custom.regex`        | Manual integrity review after generic rules         |

`.github/renovate.json` restricts enabled managers and explicitly enables `custom.regex`. Actual
production file patterns and RE2 named captures are exercised, with missing/duplicate/moved-file and
native overlap failures. Actions and shared refs are replaced with Renovate's own update code, then
re-extracted to check identity and immutable version pairing. Later package rules preserve manual
approval and disable automerge for integrity-sensitive pins after generic compatible automerge.

The immutable shared BoxFerry checkout owns all its image tags/digests, feature lock, downloaded
tool checksums and Kubernetes versions. They are not copied or re-extracted as KubernetesLens pins.
Updating that SHA requires upstream native manager/custom overlap, checksum coupling, amd64/arm64
and image replacement evidence. BoxFerry #446 records remaining arm64 execution. Fixtures,
historical evidence and the future Kubernetes 1.20 compatibility anchor cannot auto-advance.

The official [container distribution](https://docs.renovatebot.com/getting-started/running/#docker-images)
was checked through Context7. Registry manifest bytes are retained in
[evidence](renovate-image-2026-10-09.manifest); SHA-256 is the digest recorded in the production
pin, with linux/amd64 and linux/arm64 descriptors. Actual extraction/RE2 evidence here is amd64 only.
The inherited shared lockfile release-age guard remains unchanged and applies to the new Cargo graph; no local npm product graph is introduced. [#17](https://github.com/Strukturpiloten/kubernetes-lens/issues/17)
records its separately observed metadata-budget limitation; no guard was weakened.

No Renovate regression command opens PRs or performs platform writes. The pinned Renovate internal
API is test-only; tool updates intentionally require the regression suite to remain compatible.
Sources: [regex manager](https://github.com/renovatebot/renovate/blob/main/lib/modules/manager/custom/regex/readme.md)
and [package rules](https://docs.renovatebot.com/configuration-options/#packagerules), retrieved through
Context7 on 2026-10-09. RE2 does not support lookahead or backreferences, and later matching rules override
previous options. A Python regex match alone is insufficient evidence.

### Frozen compatibility inputs

`docs/compatibility/**` and `schemas/capabilities/**` are explicit Renovate exclusions. Historical
conformance tools, node images, immutable schema/feature sources and the 1.20–1.37 ceiling are
reviewed fixture/specification anchors, not operational update targets. Their exact provenance,
licenses, checksums and exclusions live in the capability ledger. Modern profiles reference the
canonical immutable BoxFerry installer instead of introducing another checksum owner or manager.
Actual Renovate/RE2 regressions verify exclusions and show that removing them exposes extraction
even if a future manager recognizes a compatibility path. Operational shared-reference/image
managers, grouping, manual approvals and native conformance boundaries remain unchanged.

The default-off observer's fixed strace 7.2 profile is defined in
`schemas/capabilities/native-wait-observer-profile.json`; its private Rust allowlist is a checked
consumer. It is a historical conformance anchor, with no operational installer or second shared
tool inventory. Existing capability-path exclusions apply without a Renovate configuration change.
The actual Renovate/RE2 tests check exclusion, future-manager extraction when that exclusion is
removed, and source/ledger drift. A new profile needs reviewed integrity and runtime evidence;
the executable fingerprint alone does not authenticate its loader or shared libraries.

### Foundation parser dependency evidence

The reviewed parser choice is yaml-rust2 0.13.0 with default encoding features disabled, using
custom marked events rather than YamlLoader. Its declared MSRV is Rust 1.85; license is
MIT OR Apache-2.0. Exact serde/serde_json pins and `raw_value` support ordered strict duplicate
checking and preserved numeric lexemes; their declared MSRVs are below 1.85 and licenses are
MIT OR Apache-2.0. Cargo.lock records normal registry checksums for all transitive packages.
No checksum was invented, license policy weakened, or age guard bypassed. Current versions are
owned once by Cargo declarations and the existing native Renovate Cargo manager; extraction,
missing-manager and effective grouping/approval regressions cover the newly introduced pins.

The embedded immutable Kubernetes capability ledger retains upstream source attribution and
source/license links. Package inclusion explicitly retains the ledger and Apache-2.0 license
asset. Those source/compatibility anchors remain excluded from operational Renovate updates.
The separately tracked #17 npm whole-metadata budget problem does not justify an exception:
the Cargo guard already requests bounded per-version crate metadata and still fails closed.

Linux acquisition also pins libc 0.2.190 (Rust 1.65 MSRV, MIT OR Apache-2.0), solely for safe
`OpenOptionsExt` no-follow/nonblocking/directory constants. It introduces no unsafe code.
Its per-version registry record is unyanked, published 2026-10-02, and Cargo.lock records the
normal verified registry checksum. The dependency is Linux-target-gated and owned by the same
Cargo Renovate manager; source facts and runtime tool pins are unchanged.

### Native timezone recognition

The workload implementation uses exact `jiff-tzdb 0.1.9` with default features disabled.
Its reviewed registry/archive SHA-256 is `fa8377070c6bae868759445e5a77f66d84f0b72f3a054bfb00e6d038b8282da7`;
it has no dependencies, Rust 1.70 MSRV and `Unlicense OR MIT` licensing (the existing MIT allowance suffices).
The embedded IANA release is 2026e, with 598 names and a 206,788-byte TZif payload.
Exact-case name recognition uses `available()`; the case-insensitive `get()` lookup is not an admission oracle.
Recognition against this bundled data is distinct from a Kubernetes server's Go/system/GOROOT timezone data.
Names absent from the bundle cannot be declared universally invalid or accepted by an unknown server.
No ambient timezone files or cluster input are read.

The sole operational pin owner is the native Cargo manager. A later package rule isolates timezone-data
updates, requires Dashboard approval and disables automerge after generic rules. Actual Renovate
extraction and effective-policy regressions cover this owner and a rule-order mutation that would
incorrectly enable automerge. Updating the bundle requires review of its data witness and native
expectations; it does not expand the frozen Kubernetes/resource goal automatically.

The protected binary primitive uses exact `base64 0.22.1` with default features disabled. Its
approved registry archive checksum is
`72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6`, recorded in Cargo.lock.
Registry/archive metadata records Rust 1.48 MSRV, MIT OR Apache-2.0 licensing and no normal
transitive dependencies. The archive is a dependency, not an oracle or copied implementation.
Cargo is its only operational pin owner. The final effective Renovate rule groups it as Native
binary codecs, requires Dependency Dashboard approval and disables automerge. Extraction,
replacement, missing-owner and rule-order regressions accompany this pin. Backend updates require
review of bounded slice APIs, padding/tail-bit behavior and privacy; no native conformance claim
follows from using the backend.

Optional Linux supervised renderer dependencies (`nix`, `rustix`, `command-fds`, `close_fds`,
`sha2`) use exact Cargo versions and locked registry checksums. Renovate's final supervised-renderer
rule requires dashboard approval and disables automerge; extraction, replacement and rule-order
regressions own these pins once. Shared official renderer/tool integrity inventories remain owned
by BoxFerry; this library adds no duplicate inventory.

### Explicit owned kind VM image

Issue #62 adds one operational prerequisite outside the shared tool inventory:
`scripts/kind-vm-image.json` owns the Fedora CoreOS stable x86_64 QEMU archive release and compressed
SHA-256 together. Its sole updater is an exact-path `custom.regex` manager using the official stable
stream custom datasource. Runtime derives the fixed official archive URL; it does not introduce a
second checksum/version inventory. Shared kind/kubectl pins, historical node profiles and compatibility
anchors retain their existing owners and exclusions.

The selected Renovate 44.139.0 engine supports the four-component regex versioning `build` group and
transforms the custom datasource's release `digest` into `newDigest`. Real-engine regressions cover
projection, malformed/missing metadata, exclusive ownership, exact paired replacement, ordering and
effective policy. The dedicated `Owned kind VM image` group follows generic automerge rules, requires
Dependency Dashboard approval and disables automerge. The global three-day minimum age is unchanged.
The stream has no authoritative image-publication timestamp: neither stream modification nor build
time is substituted. `timestamp-required` therefore holds discovered updates pending; this is
truthfully a discovery/review aid, not automatic image promotion. A maintainer must separately verify
release age/provenance/integrity before an explicit manual pin promotion. No age exception is supplied.

The operational pin authenticates compressed archive bytes when acquired. It does not establish
image download, signature verification, redistribution permission or VM/runtime qualification.

The manual-only [hosted prerequisite workflow](../fixtures/hosted-native-prerequisites.md) reuses
existing checkout SHA/tag and hosted-label declarations under the native `github-actions` owner.
Its Action grouping/pinning and runner Dashboard-approval/no-automerge policy use the existing
rules unchanged. `scripts/test-renovate.mjs` verifies actual extraction of both declarations,
checkout SHA/tag replacement and effective consumer policy. The standard-library collector adds
no dependency, distribution, installer or managed version; observed host hashes/version prefixes
are historical per-run facts and do not become another inventory or admitted native tool manifest.

## base64 0.23.1 adoption

On 2026-12-15, KubernetesLens adopted exact `base64 0.23.1` with default features disabled.
The signed squash `491bef3448a56d1ddb5003899b7f49796d2d9cc0` changed only Cargo.toml and Cargo.lock.
The native Cargo manager remains the sole Renovate owner. [KubernetesLens #86](https://github.com/Strukturpiloten/kubernetes-lens/pull/86)

The registry archive SHA-256 is `ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5`,
matching Cargo.lock. The registry records publication at 2026-08-04 12:34:31.976297 UTC and marked
the version unyanked during review. The archive declares Rust 1.71.0 and MIT OR Apache-2.0, includes
both license texts, and has no normal or build dependencies.
[Release metadata](https://crates.io/api/v1/crates/base64/0.23.1) ·
[Sparse index](https://index.crates.io/ba/se/base64) ·
[Registry archive](https://static.crates.io/crates/base64/base64-0.23.1.crate)

The locked default and all-feature graphs activate no base64 features, including `simd-unsafe`.
The bounded slice calls use the scalar `GeneralPurpose` engine. The focused `native_processing`
suite passed all 13 tests on each of Rust 1.98.1 and 1.100.1 against the isolated version overlay.
The protected Rust job also ran these tests on the squash. The evidence covers canonical padding
and output, native unused trailing bits and CR/LF, redaction and processing bounds. Kubernetes
native conformance remains pending.
[Codec tests](https://github.com/Strukturpiloten/kubernetes-lens/blob/491bef3448a56d1ddb5003899b7f49796d2d9cc0/tests/native_processing.rs) ·
[Protected Rust job](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49463107899/job/152264945500)

Ordinary CI passed on synthetic candidate `8da9345f229bc8467ece4a969f3deb215f43bb6c`. Both installed
BoxFerry #768 callbacks recorded the same passing base64 row under the ordinary 72-hour third-party
rule. [Ordinary CI](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49411568207/attempts/1) ·
[Requested receipt](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49411576592/attempts/1) ·
[Completed receipt](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49415476153/attempts/1)

Protected CI passed on the squash and its waiter accepted the exact #768 requested receipt against
sole parent `e658c3d171e61b72a6568b91c5c5da6915ad9acf`. That receipt retained the incomplete-history
fence and suspended effects. The separate protected completion callback refused an unready queue
source binding and produced no checkpoint. The squash's first push passed, with no new age
evaluation for the accepted dependency.
[Protected CI](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49463107899/attempts/1) ·
[Protected requested receipt](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49463113173/attempts/1) ·
[Failed completion callback](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49465276928/attempts/1) ·
[First push](https://github.com/Strukturpiloten/kubernetes-lens/actions/runs/49465311376/attempts/1)
