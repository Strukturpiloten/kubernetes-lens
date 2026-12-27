# KubernetesLens

KubernetesLens is an independent Rust library repository for native Kubernetes configuration.
This **unpublished foundation** provides bounded strict YAML/JSON parsing, private source evidence,
identities and Lists, explicit Kubernetes 1.20–1.37 target facts, supplied-only references,
merge-safe edits, deterministic private in-memory output and explicit bounded Linux input reads.
Typed workload support covers Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
ReplicationController, Job and historical/current CronJob APIs, with validation, supplied facts
and native generation. Typed access, RBAC, scaling and policy resources and six networking kinds
use the same bounded native contracts. Networking covers Service, Endpoints, EndpointSlice,
Ingress, IngressClass and NetworkPolicy across ten served roots, with finite validation and
supplied-only graph evidence. Typed configuration and storage support adds ConfigMap, Secret, PersistentVolumeClaim,
PersistentVolume and StorageClass; see [storage support and limits](docs/storage.md).
Typed extension definitions and source-bound custom-document schema checks are available; see
[extension support and limits](docs/extensions.md). No Kubernetes
minor, renderer or runtime conformance is claimed. Explicit offline renderer plans, protected generated charts/projects, and an opt-in Linux supervisor
are delivered; see [renderer interfaces](docs/formats.md). Live cluster operations are not delivered. See [workload support and limits](docs/workloads.md),
[access support and limits](docs/access.md) and [networking support and limits](docs/networking.md).
See the [foundation API and integration contract](docs/foundation-api.md).
Shared native-processing limits now cover cumulative charged payload/work and diagnostic reports.
Protected binary values and exact supplied-quantity ordering are available without claiming native
rounding, storage provisioning or controller behavior.

Rust edition 2024, minimum supported Rust 1.98.1, MPL-2.0. The existing license is preserved.
The `0.1.0` manifest version is a local package identity, not a published release.

## Development

Use the [shared BoxFerry development tools](docs/development-environment.md) as needed. Before an
ordinary PR, run the applicable [changed-file checks](docs/testing.md#local-validation-before-a-pull-request).
Local tests and the complete local gate are available for additional feedback. Documentation-only
local checks need neither Rust compilation nor container tooling.

## Project documents

- [Architecture](docs/architecture.md) and [decisions](docs/decisions/README.md)
- [API stability](docs/api-stability.md), [testing](docs/testing.md), [dependencies](docs/dependency-policy.md)
- [Release boundaries](docs/releasing.md) and [platform support](docs/platform-support.md)
- [Bootstrap parity and immutable baselines](docs/bootstrap-parity.md)
- [Contributing](CONTRIBUTING.md), [security](SECURITY.md), [documentation index](docs/README.md)

Native work follows [KubernetesLens #7](https://github.com/Strukturpiloten/kubernetes-lens/issues/7),
after [bootstrap #6](https://github.com/Strukturpiloten/kubernetes-lens/issues/6).
External repository administration is tracked in [#16](https://github.com/Strukturpiloten/kubernetes-lens/issues/16).
