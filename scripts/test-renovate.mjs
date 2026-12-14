#!/usr/bin/env node
/** Real Renovate extraction/RE2/replacement/rule-order contracts. No platform operations. */
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(await fs.readFile(path.join(root, ".github/automation.json"), "utf8"));
assert.match(manifest.revision, /^[a-f0-9]{40}$/, "shared automation must be immutable");
const prepared = spawnSync(
  "python3",
  [
    "-c",
    [
      "from pathlib import Path",
      "import json, runpy, sys",
      "root = Path(sys.argv[1])",
      "launcher = runpy.run_path(str(root / 'scripts/prepare-renovate.py'))",
      "with launcher['selected_project']() as project:",
      "    presets = project.parent / 'renovate-presets'",
      "    print(json.dumps({'pin': (project / 'renovate-runtime.json').read_text(),",
      "        'presets': {name: json.loads((presets / (name + '.json')).read_text())",
      "                    for name in ('common', 'rust')}}))",
    ].join("\n"),
    root,
  ],
  { encoding: "utf8", timeout: 180_000, maxBuffer: 1_048_576 },
);
assert.equal(prepared.status, 0, prepared.stderr || prepared.error?.message);
const selectedSource = JSON.parse(prepared.stdout);
const runtimePin = JSON.parse(selectedSource.pin);
assert.deepEqual(Object.keys(runtimePin), ["image"]);
const toolImage = runtimePin.image;
const imageMatch = toolImage.match(
  /^(ghcr\.io\/renovatebot\/renovate):([0-9]+\.[0-9]+\.[0-9]+)@(sha256:[a-f0-9]{64})$/,
);
assert(imageMatch, "producer runtime must declare an exact official version and digest");
const [, toolName, toolVersion, toolDigest] = imageMatch;

const renovateRoot = path.join(root, ".ci-tools/renovate");
assert.equal(
  (await fs.readFile(path.join(renovateRoot, "source-image.txt"), "utf8")).trim(),
  toolImage,
  "extracted runtime must record the same reviewed immutable OCI source",
);
const runtimePackage = JSON.parse(
  await fs.readFile(path.join(renovateRoot, "package.json"), "utf8"),
);
assert.equal(runtimePackage.name, "renovate", "the extracted package must be Renovate");
assert.equal(runtimePackage.version, toolVersion, "test runtime must match the exact Renovate pin");
const require = createRequire(path.join(renovateRoot, "package.json"));
const load = (name) => import(pathToFileURL(path.join(renovateRoot, "dist", name)));
const { parse } = require("yaml");
const { GlobalConfig } = await load("config/global.js");
GlobalConfig.set({ localDir: root });
process.env.LOG_LEVEL = "fatal";
const { init } = await load("logger/index.js");
await init();
const { regEx, regexEngineStatus } = await load("util/regex.js");
const { matchRegexOrGlob } = await load("util/string-match.js");
const { validateConfig } = await load("config/validation.js");
const { applyPackageRules } = await load("util/package-rules/index.js");
const { resolveConfigPresets } = await load("config/presets/index.js");
const { doAutoReplace } = await load("workers/repository/update/branch/auto-replace.js");
const custom = await load("modules/manager/custom/regex/index.js");
const actions = await load("modules/manager/github-actions/extract.js");
const rust = await load("modules/manager/rust-toolchain/extract.js");
const cargo = await load("modules/manager/cargo/extract.js");
const rawConfig = JSON.parse(await fs.readFile(path.join(root, ".github/renovate.json"), "utf8"));
assert.equal(
  regexEngineStatus.type,
  "available",
  "actual Renovate RE2 engine from the immutable OCI artifact is mandatory",
);
assert.throws(
  () => regEx("a(?=b)", undefined, false),
  /regular expression|config-validation/,
  "RE2 must reject unsupported lookahead",
);
assert.throws(
  () => regEx("(a)\\1", undefined, false),
  /regular expression|config-validation/,
  "RE2 must reject backreferences",
);
// Native preset resolution uses bytes from the exact verified shared commit.
// Only transport is cached; inheritance and package rules remain Renovate's own.
const { init: initPresetCache, set: cachePreset } = await load("util/cache/memory/index.js");
initPresetCache();
const presetCacheKeys = await load("util/cache/package/key.js");
function presetCacheKey(reference) {
  // 44.139 uses this literal key; later44.x exposes the engine's own key builder.
  return typeof presetCacheKeys.buildCacheKey === "function"
    ? presetCacheKeys.buildCacheKey("preset", reference)
    : `preset:${reference}`;
}
for (const reference of rawConfig.extends) {
  const match = reference.match(
    /^github>Strukturpiloten\/boxferry\/\/renovate-presets\/(common|rust)#([a-f0-9]{40})$/,
  );
  assert(match, "only reviewed immutable shared presets are accepted");
  assert.equal(match[2], manifest.revision, "preset and implementation must advance together");
  cachePreset(`preset:${reference}`, selectedSource.presets[match[1]]);
}
const validated = await validateConfig("repository", rawConfig);
assert.deepEqual(
  validated.errors,
  [],
  "production config must pass the supported Renovate validator",
);
assert.deepEqual(validated.warnings, [], "production config must have no validation warnings");
const { config, visitedPresets } = await resolveConfigPresets(structuredClone(rawConfig));
const effectiveConfig = config;
assert(
  visitedPresets.merged.includes("config:best-practices"),
  "actual configured preset must participate",
);
assert(!effectiveConfig.extends, "all bundled production presets must be resolved");
assert(
  effectiveConfig.packageRules.length > rawConfig.packageRules.length,
  "inherited generic preset rules must participate",
);
assert(
  config.enabledManagers.includes("custom.regex"),
  "restricted manager list must enable custom.regex",
);
for (const manager of config.customManagers) {
  if (manager.customType === "regex") {
    for (const pattern of manager.matchStrings) regEx(pattern);
  }
  for (const pattern of manager.managerFilePatterns) {
    assert.equal(typeof pattern, "string");
    assert(pattern.length > 0);
    if (pattern.startsWith("/") && pattern.endsWith("/")) regEx(pattern.slice(1, -1));
    else matchRegexOrGlob("unmatched-fixture.txt", pattern);
  }
}

const sharedManagerIndex = config.customManagers.findIndex(
  (manager) =>
    manager.customType === "regex" &&
    manager.matchStrings.some((pattern) => pattern.includes("currentValue=automation-v1")),
);
assert(sharedManagerIndex >= 0, "shared automation references must have an owner");
const workflowFiles = (await fs.readdir(path.join(root, ".github/workflows")))
  .filter((f) => /\.ya?ml$/.test(f))
  .map((f) => `.github/workflows/${f}`);
const files = new Map(
  await Promise.all(
    [
      ...workflowFiles,
      "scripts/cargo-llvm-cov.version",
      "scripts/kind-vm-image.json",
      "rust-toolchain.toml",
      "Cargo.toml",
      ".github/automation.json",
      ".github/renovate.json",
    ].map(async (f) => [f, await fs.readFile(path.join(root, f), "utf8")]),
  ),
);
const ignored = (file, cfg) => cfg.ignorePaths.some((pattern) => matchRegexOrGlob(file, pattern));
const key = (file, dep) =>
  JSON.stringify([file, dep.depName, dep.currentValue, dep.currentDigest ?? null, dep.datasource]);
async function inventory(input = files, cfg = config) {
  const out = [];
  for (const [file, content] of input) {
    if (ignored(file, cfg)) continue;
    for (const [manager, implementation, applicable] of [
      ["github-actions", actions, /^\.github\/workflows\/.*\.ya?ml$/.test(file)],
      ["rust-toolchain", rust, file === "rust-toolchain.toml"],
      ["cargo", cargo, file === "Cargo.toml"],
    ]) {
      if (!applicable || !cfg.enabledManagers.includes(manager)) continue;
      const result = await implementation.extractPackageFile(content, file, {});
      for (const dep of result?.deps ?? []) {
        if (dep.currentValue?.includes("${{")) {
          assert.equal(dep.depType, "uses-with");
          assert.equal(dep.currentValue, "${{ steps.shared-node.outputs.version }}");
          continue; // derived runtime has no second local version pin
        }
        out.push({ file, manager, dep, extraction: result });
      }
    }
    for (const definition of cfg.customManagers) {
      const manager = `custom.${definition.customType}`;
      if (
        !cfg.enabledManagers.includes(manager) ||
        !definition.managerFilePatterns.some((pattern) => matchRegexOrGlob(file, pattern))
      )
        continue;
      const implementation =
        definition.customType === "regex"
          ? custom
          : await load(`modules/manager/custom/${definition.customType}/index.js`);
      const result = await implementation.extractPackageFile(content, file, definition);
      for (const dep of result?.deps ?? [])
        out.push({ file, manager, dep, extraction: result, definition });
    }
  }
  return out;
}
function expected(input = files) {
  const out = [];
  for (const [file, text] of input) {
    if (/^\.github\/workflows\/.*\.ya?ml$/.test(file)) {
      const workflow = parse(text);
      // Renovate owns each literal declaration once. YAML aliases share that source pin.
      for (const match of text.matchAll(
        /uses:\s+([^@\s]+)@([a-f0-9]{40}) # (v[0-9.]+|automation-v1)/g,
      )) {
        out.push(
          key(file, {
            depName: match[3] === "automation-v1" ? "Strukturpiloten/boxferry" : match[1],
            currentDigest: match[2],
            currentValue: match[3],
            datasource: match[3] === "automation-v1" ? "github-digest" : "github-tags",
          }),
        );
      }
      for (const match of text.matchAll(
        /^\s+(?:AUTOMATION_SHA|automation[-_]sha):\s*['"]?([a-f0-9]{40})/gm,
      )) {
        out.push(
          key(file, {
            depName: "Strukturpiloten/boxferry",
            currentValue: "automation-v1",
            currentDigest: match[1],
            datasource: "github-digest",
          }),
        );
      }
      for (const job of Object.values(workflow.jobs)) {
        if (job["runs-on"]) {
          const [name, ...version] = job["runs-on"].split("-");
          out.push(
            key(file, {
              depName: name,
              currentValue: version.join("-"),
              datasource: "github-runners",
            }),
          );
        }
        for (const step of job.steps ?? []) {
          if (step.with?.repository && /^[0-9a-f]{40}$/.test(step.with.ref)) {
            out.push(
              key(file, {
                depName: step.with.repository,
                currentValue: "automation-v1",
                currentDigest: step.with.ref,
                datasource: "github-digest",
              }),
            );
          }
        }
      }
    } else if (file === ".github/automation.json") {
      out.push(
        key(file, {
          depName: "Strukturpiloten/boxferry",
          currentValue: "automation-v1",
          currentDigest: JSON.parse(text).revision,
          datasource: "github-digest",
        }),
      );
    } else if (file === ".github/renovate.json") {
      for (const reference of JSON.parse(text).extends) {
        const match = reference.match(
          /^github>Strukturpiloten\/boxferry\/\/renovate-presets\/(?:common|rust)#([a-f0-9]{40})$/,
        );
        assert(match);
        out.push(
          key(file, {
            depName: "Strukturpiloten/boxferry",
            currentValue: "automation-v1",
            currentDigest: match[1],
            datasource: "github-digest",
          }),
        );
      }
    } else if (file === "scripts/cargo-llvm-cov.version") {
      const version = text.trimEnd();
      assert.match(version, /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/);
      assert.equal(text, `${version}\n`, "the exact version ends with one LF");
      out.push(
        key(file, {
          depName: "cargo-llvm-cov",
          currentValue: version,
          datasource: "crate",
        }),
      );
    } else if (file === "Cargo.toml") {
      // Independent finite Cargo declaration inventory, including exact inline-table pins.
      for (const section of text.matchAll(
        /\[(?:dependencies|target\.[^\n]+\.dependencies)\]\n([\s\S]*?)(?=\n\[|$)/g,
      )) {
        for (const match of section[1].matchAll(
          /^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^\n]*version\s*=\s*"([^"]+)")/gm,
        )) {
          const currentValue = match[2] ?? match[3];
          assert(/^=\d+\.\d+\.\d+$/.test(currentValue), "product Cargo dependencies must be exact");
          out.push(key(file, { depName: match[1], currentValue, datasource: "crate" }));
        }
      }
    } else if (file === "rust-toolchain.toml") {
      out.push(
        key(file, {
          depName: "rust",
          currentValue: text.match(/channel = "([^"]+)"/)[1],
          datasource: "rust-version",
        }),
      );
    } else if (file === "scripts/kind-vm-image.json") {
      const image = JSON.parse(text);
      assert.deepEqual(Object.keys(image), ["schema", "release", "archive_sha256"]);
      assert.equal(image.schema, "kubernetes-lens-owned-vm-image-v1");
      assert.match(image.release, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/);
      assert.match(image.archive_sha256, /^[a-f0-9]{64}$/);
      out.push(
        key(file, {
          depName: "fedora-coreos-qemu-x86_64-stable",
          currentValue: image.release,
          currentDigest: image.archive_sha256,
          datasource: "custom.fcos-qemu-x86_64-stable",
        }),
      );
    }
  }
  return out.sort();
}
function ownership(actual, expectedPins = expected()) {
  assert.deepEqual(
    actual.map((row) => key(row.file, row.dep)).sort(),
    expectedPins,
    "every operational pin must be extracted exactly once, by one manager",
  );
  const owners = new Map();
  for (const row of actual) {
    // One dependency may have native workflow pins and separate custom input pins.
    // Exclusivity applies to each replacement span, not its shared source identity.
    const id = JSON.stringify([row.file, row.dep.replaceString ?? key(row.file, row.dep)]);
    const owner = owners.get(id);
    assert(!owner || owner === row.manager, `native/custom manager overlap for ${id}`);
    owners.set(id, row.manager);
  }
}
const actual = await inventory();
ownership(actual);
const legacyRuntimePin = "scripts/renovate-tool.json";
await assert.rejects(fs.access(path.join(root, legacyRuntimePin)), { code: "ENOENT" });
assert.deepEqual(await inventory(new Map([[legacyRuntimePin, selectedSource.pin]])), []);
assert(!actual.some((row) => row.dep.depName === toolName));

const producerPin = "automation/renovate-runtime.json";
const imageRows = await inventory(new Map([[producerPin, selectedSource.pin]]));
assert.equal(imageRows.length, 1, "the producer's exact pin has one shared manager");
const [imageRow] = imageRows;
assert.equal(imageRow.manager, "custom.regex");
assert.equal(imageRow.dep.datasource, "docker");
assert.equal(imageRow.dep.depName, toolName);
assert.equal(imageRow.dep.currentValue, toolVersion);
assert.equal(imageRow.dep.currentDigest, toolDigest);
const coverageFile = "scripts/cargo-llvm-cov.version";
const coverageRows = actual.filter((row) => row.dep.depName === "cargo-llvm-cov");
assert.equal(coverageRows.length, 1, "actual manager extraction must find one coverage pin");
const [coverageRow] = coverageRows;
assert.equal(coverageRow.file, coverageFile);
assert.equal(coverageRow.manager, "custom.regex");
const coverageText = files.get(coverageFile);
assert(
  !rawConfig.customManagers.some((manager) => manager.depNameTemplate === "cargo-llvm-cov"),
  "the shared preset owns the coverage tool declaration",
);
const nativeCargo = await cargo.extractPackageFile(files.get("Cargo.toml"), "Cargo.toml", {});
assert(
  !nativeCargo.deps.some((dep) => dep.depName === "cargo-llvm-cov"),
  "the coverage tool must stay outside ordinary Cargo dependency extraction",
);
const sharedRustRows = actual.filter(
  (row) =>
    row.file === ".github/workflows/ci.yml" &&
    row.manager === "github-actions" &&
    row.dep.datasource === "github-digest" &&
    /shared-rust-(?:ci|semver)\.yml@/.test(row.dep.replaceString ?? ""),
);
assert.equal(
  sharedRustRows.length,
  4,
  "quality, API, coverage and MSRV references have unique native owners",
);
assert(
  sharedRustRows.every(
    (row) =>
      row.manager === "github-actions" &&
      row.dep.depName === "Strukturpiloten/boxferry" &&
      row.dep.currentValue === "automation-v1" &&
      row.dep.currentDigest === manifest.revision,
  ),
);
// New manual observation is a consumer of existing native owners, never a custom inventory.
const hostedFile = ".github/workflows/hosted-native-prerequisites.yml";
const hostedRows = actual.filter((row) => row.file === hostedFile);
assert.equal(hostedRows.length, 2, "one checkout SHA/tag and one hosted label must extract");
assert(hostedRows.every((row) => row.manager === "github-actions"));
const hostedAction = hostedRows.find((row) => row.dep.depType === "action");
const hostedRunner = hostedRows.find((row) => row.dep.datasource === "github-runners");
assert(hostedAction && hostedRunner, "actual native extraction must include both consumers");
assert.equal(hostedAction.dep.depName, "actions/checkout");
const canonicalCheckout = actual.find(
  (row) => row.file === ".github/workflows/ci.yml" && row.dep.depName === "actions/checkout",
);
const canonicalRunner = actual.find(
  (row) => row.file === ".github/workflows/ci.yml" && row.dep.datasource === "github-runners",
);
assert(canonicalCheckout && canonicalRunner);
assert.equal(hostedAction.dep.currentDigest, canonicalCheckout.dep.currentDigest);
assert.equal(hostedAction.dep.currentValue, canonicalCheckout.dep.currentValue);
assert.equal(hostedRunner.dep.depName, canonicalRunner.dep.depName);
assert.equal(hostedRunner.dep.currentValue, canonicalRunner.dep.currentValue);

assert(
  actual.filter((row) => row.manager === "cargo").length >= 3,
  "foundation parser Cargo dependencies must be owned",
);
const timezoneOwners = actual.filter((row) => row.dep.depName === "jiff-tzdb");
assert.equal(timezoneOwners.length, 1, "bundled timezone pin has exactly one owner");
assert.equal(timezoneOwners[0].manager, "cargo");
const binaryFile = "Cargo.toml";
const binaryOriginal = files.get(binaryFile);
const binarySource = spawnSync(
  "python3",
  [
    "-c",
    [
      "import json, sys, tomllib",
      "dependencies = tomllib.loads(sys.stdin.read())['dependencies']",
      "print(json.dumps(dependencies.get('base64')))",
    ].join("\n"),
  ],
  { input: binaryOriginal, encoding: "utf8", timeout: 5_000, maxBuffer: 8_192 },
);
assert.equal(binarySource.status, 0, binarySource.stderr || binarySource.error?.message);
const binaryDependency = JSON.parse(binarySource.stdout);
assert(binaryDependency, "base64 must have an inline dependency declaration");
assert.match(binaryDependency.version, /^=\d+\.\d+\.\d+$/, "base64 must declare an exact version");
assert.equal(binaryDependency["default-features"], false, "base64 must disable its default features");
const binaryDeclaration = binaryOriginal.match(
  /^base64[ \t]*=[ \t]*\{([^}\n]*)\}[ \t]*(?:#.*)?$/m,
);
assert(binaryDeclaration, "base64 must have an inline dependency declaration");
const [binaryLine, binaryOptions] = binaryDeclaration;
const binaryVersion = binaryOptions.match(
  /((?:^|,)[ \t]*version[ \t]*=[ \t]*")(=\d+\.\d+\.\d+)(?="[ \t]*(?:,|$))/,
);
assert(binaryVersion, "base64 must have a replaceable exact version field");
const [binaryVersionField, binaryVersionPrefix, binaryPin] = binaryVersion;
assert.equal(binaryPin, binaryDependency.version);
const binaryOwners = actual.filter((row) => row.dep.depName === "base64");
assert.equal(binaryOwners.length, 1, "native binary pin has exactly one owner");
const [binaryRow] = binaryOwners;
assert.equal(binaryRow.file, binaryFile);
assert.equal(binaryRow.manager, "cargo");
assert.equal(binaryRow.dep.currentValue, binaryPin);
const rendererPins = ["nix", "rustix", "command-fds", "close_fds", "sha2"];
for (const name of rendererPins) {
  const owners = actual.filter((row) => row.dep.depName === name);
  assert.equal(owners.length, 1, `${name} renderer pin has exactly one owner`);
  assert.equal(owners[0].manager, "cargo");
}
const withoutCargo = structuredClone(config);
withoutCargo.enabledManagers = withoutCargo.enabledManagers.filter(
  (manager) => manager !== "cargo",
);
const missingCargo = await inventory(files, withoutCargo);
assert.throws(() => ownership(missingCargo));

// Meaningful negative manager mutations: they must fail the same production inventory assertion.
const withoutCustom = structuredClone(config);
withoutCustom.enabledManagers = withoutCustom.enabledManagers.filter((m) => m !== "custom.regex");
const missingCustom = await inventory(files, withoutCustom);
assert.throws(() => ownership(missingCustom));
const jsonataFile = "test-custom-manager.json";
const jsonataInput = new Map([
  [jsonataFile, '{"packages":[{"name":"fixture/dep","version":"1.2.3"}]}'],
]);
const withJsonata = structuredClone(config);
withJsonata.customManagers.push({
  customType: "jsonata",
  fileFormat: "json",
  managerFilePatterns: [jsonataFile],
  matchStrings: ['packages.{"depName": name, "currentValue": version}'],
  datasourceTemplate: "github-tags",
});
assert.deepEqual(await inventory(jsonataInput, withJsonata), []);
withJsonata.enabledManagers.push("custom.jsonata");
const jsonataRows = await inventory(jsonataInput, withJsonata);
assert.deepEqual(
  jsonataRows.map(({ manager, dep }) => [manager, dep.depName, dep.currentValue, dep.datasource]),
  [["custom.jsonata", "fixture/dep", "1.2.3", "github-tags"]],
);
assert.throws(() => ownership([...actual, actual.find((r) => r.manager === "custom.regex")]));
assert.throws(() =>
  ownership([
    ...actual,
    {
      ...actual.find((r) => r.manager === "github-actions"),
      manager: "custom.regex",
    },
  ]),
);
assert.throws(() => ownership(missingCustom));
const duplicated = structuredClone(config);
duplicated.customManagers.push(structuredClone(duplicated.customManagers[sharedManagerIndex]));
const duplicateExtraction = await inventory(files, duplicated);
assert.throws(() => ownership(duplicateExtraction));
const wrongPath = structuredClone(config);
wrongPath.customManagers[sharedManagerIndex].managerFilePatterns = ["/^moved\/.*$/"];
const missingExtraction = await inventory(files, wrongPath);
assert.throws(() => ownership(missingExtraction));
const movedFiles = new Map(files);
const movedContent = movedFiles.get(".github/workflows/ci.yml");
movedFiles.delete(".github/workflows/ci.yml");
movedFiles.set(".github/workflows/renamed.yml", movedContent);
ownership(await inventory(movedFiles), expected(movedFiles));
const noDatasource = structuredClone(config.customManagers[sharedManagerIndex]);
delete noDatasource.datasourceTemplate;
assert.equal(
  custom.extractPackageFile(movedContent, ".github/workflows/ci.yml", noDatasource),
  null,
  "missing required datasource must not extract a valid dependency",
);
const historical = new Map([
  ["fixtures/old-workflow.yml", movedContent],
  ["docs/evidence/old.yml", movedContent],
  [".shared-tools/.github/workflows/ci.yml", movedContent],
]);
assert.deepEqual(
  await inventory(historical),
  [],
  "historical evidence and nested upstream pins must not auto-advance",
);
assert(
  !config.customManagers.some(
    (m) => m.customType === "regex" && m.matchStrings.some((s) => /1\\\.20|checksum|FROM /.test(s)),
  ),
  "future compatibility anchors and upstream checksums are not local custom-manager pins",
);

// Frozen sources/versions are explicit exclusions even if future managers recognize them.
const frozenFiles = new Map([
  ["docs/compatibility/historical-anchor.md", movedContent],
  ["schemas/capabilities/kubernetes-1.20-1.37.json", movedContent],
]);
const broaderManager = structuredClone(config);
broaderManager.customManagers[sharedManagerIndex].managerFilePatterns = [
  "/^(?:docs\\/compatibility|schemas\\/capabilities)\\/.*$/",
];
for (const file of frozenFiles.keys())
  assert(ignored(file, config), "frozen contract paths must be explicitly excluded");
assert.deepEqual(
  await inventory(frozenFiles, broaderManager),
  [],
  "actual engine must preserve compatibility anchors",
);
const missingExclusions = structuredClone(broaderManager);
missingExclusions.ignorePaths = missingExclusions.ignorePaths.filter(
  (pattern) => !["docs/compatibility/**", "schemas/capabilities/**"].includes(pattern),
);
assert(
  (await inventory(frozenFiles, missingExclusions)).length > 0,
  "removing frozen exclusions must expose real dependency extraction",
);
const frozenLedger = JSON.parse(
  await fs.readFile(path.join(root, "schemas/capabilities/kubernetes-1.20-1.37.json"), "utf8"),
);
const observerProfilePath = "schemas/capabilities/native-wait-observer-profile.json";
const observerProfileText = await fs.readFile(path.join(root, observerProfilePath), "utf8");
const observerProfile = JSON.parse(observerProfileText);
const observerConsumer = await fs.readFile(
  path.join(root, "src/renderer_broker/wait_observer.rs"),
  "utf8",
);
function assertObserverAnchor(profile, consumer) {
  assert.equal(profile.classification, "immutable historical conformance profile");
  assert.equal(profile.default_enabled, false);
  assert.equal(profile.pin_policy.canonical_definition, observerProfilePath);
  assert.equal(profile.pin_policy.operational_installer, null);
  assert.equal(profile.pin_policy.renovate_exclusion, "schemas/capabilities/**");
  assert(Array.isArray(profile.runtime_evidence));
  assert.match(profile.profile.executable_sha256, /^[a-f0-9]{64}$/);
  for (const [name, value] of [
    ["PROFILE", profile.profile.name],
    ["TOOL", profile.profile.executable],
    ["TOOL_SHA", profile.profile.executable_sha256],
  ]) {
    const actual = consumer.match(new RegExp(`const ${name}: &str = "([^"]+)";`));
    assert(actual, `fixed observer consumer must expose ${name}`);
    assert.equal(actual[1], value, `fixed observer ${name} must match its anchor`);
  }
  assert.equal(profile.profile.name, `strace-${profile.profile.version}-supervisor-wait-v1`);
}
assertObserverAnchor(observerProfile, observerConsumer);
const changedObserverAnchor = structuredClone(observerProfile);
changedObserverAnchor.profile.executable_sha256 = "0".repeat(64);
assert.throws(() => assertObserverAnchor(changedObserverAnchor, observerConsumer));
const changedObserverVersion = structuredClone(observerProfile);
changedObserverVersion.profile.version = "7.3";
assert.throws(() => assertObserverAnchor(changedObserverVersion, observerConsumer));
assert.deepEqual(
  await inventory(new Map([[observerProfilePath, observerProfileText]])),
  [],
  "a fixed conformance profile is not an operational pin manager",
);
const futureObserverManager = structuredClone(config);
futureObserverManager.customManagers.push({
  customType: "regex",
  managerFilePatterns: ["/^schemas\\/capabilities\\/native-wait-observer-profile\\.json$/"],
  matchStrings: ['"version":\\s*"(?<currentValue>[0-9]+\\.[0-9]+)"'],
  depNameTemplate: "strace/strace",
  datasourceTemplate: "github-tags",
  versioningTemplate: "loose",
});
assert.deepEqual(
  await inventory(new Map([[observerProfilePath, observerProfileText]]), futureObserverManager),
  [],
  "the real engine must exclude the observer anchor even with a future manager",
);
const unexcludedObserverManager = structuredClone(futureObserverManager);
unexcludedObserverManager.ignorePaths = unexcludedObserverManager.ignorePaths.filter(
  (pattern) => pattern !== "schemas/capabilities/**",
);
const exposedObserverPins = await inventory(
  new Map([[observerProfilePath, observerProfileText]]),
  unexcludedObserverManager,
);
assert.equal(exposedObserverPins.length, 1);
assert.equal(exposedObserverPins[0].dep.depName, "strace/strace");
assert.equal(exposedObserverPins[0].dep.currentValue, "7.2");
assert.deepEqual(frozenLedger.frozen_scope.claimable_supported_minors, []);
assert.equal(
  frozenLedger.canonical_tool_owner.commit.length,
  40,
  "operational tools retain one immutable external owner",
);

// Real replacement writes only to a disposable scratch tree, then re-extracts using production managers.
const scratch = await fs.mkdtemp(path.join(os.tmpdir(), "kubernetes-lens-renovate-"));
try {
  GlobalConfig.set({ localDir: scratch });
  await fs.mkdir(path.join(scratch, path.dirname(coverageFile)), { recursive: true });
  await fs.writeFile(path.join(scratch, coverageFile), coverageText);
  const [coverageMajor, coverageMinor, coveragePatch] = coverageRow.dep.currentValue.split(".");
  const coverageReplacement = `${coverageMajor}.${coverageMinor}.${Number(coveragePatch) + 1}`;
  const coverageUpdated = await doAutoReplace(
    {
      ...coverageRow.extraction,
      ...coverageRow.dep,
      manager: "regex",
      packageFile: coverageFile,
      depIndex: coverageRow.extraction.deps.indexOf(coverageRow.dep),
      newValue: coverageReplacement,
      updateType: "patch",
      ...coverageRow.definition,
    },
    coverageText,
    false,
  );
  assert.equal(coverageUpdated, `${coverageReplacement}\n`);
  const coverageAfter = new Map([[coverageFile, coverageUpdated]]);
  ownership(await inventory(coverageAfter), expected(coverageAfter));
  const sharedRows = actual.filter((row) => row.dep.datasource === "github-digest");
  assert(sharedRows.length >= 2, "both shared tools and policy commits must have owners");
  for (const row of [sharedRows[0], actual.find((r) => r.dep.depType === "action"), hostedAction]) {
    const original = files.get(row.file);
    await fs.mkdir(path.join(scratch, path.dirname(row.file)), {
      recursive: true,
    });
    await fs.writeFile(path.join(scratch, row.file), original);
    const newDigest = "a".repeat(40);
    const upgrade = {
      ...row.extraction,
      ...row.dep,
      manager: row.manager === "custom.regex" ? "regex" : row.manager,
      packageFile: row.file,
      depIndex: 0,
      newDigest,
      newValue: row.dep.currentValue,
      autoReplaceGlobalMatch: false,
    };
    // Select the right extracted index; other refs in the same file must not be touched.
    upgrade.depIndex = row.extraction.deps.indexOf(row.dep);
    const updated = await doAutoReplace(upgrade, original, false);
    assert(
      updated && updated !== original,
      "actual Renovate digest-only replacement must change the pin",
    );
    const extraction =
      row.manager === "custom.regex"
        ? custom.extractPackageFile(updated, row.file, row.definition)
        : await actions.extractPackageFile(updated, row.file, {});
    const dep = extraction.deps[upgrade.depIndex];
    assert.equal(dep.depName, row.dep.depName);
    assert.equal(
      dep.currentValue,
      row.dep.currentValue,
      "digest-only changes preserve the existing version/tag",
    );
    assert.equal(dep.currentDigest, newDigest);
    if (row.manager === "github-actions") {
      await fs.writeFile(path.join(scratch, row.file), original);
      const bumped = await doAutoReplace({ ...upgrade, newValue: "v7.0.2" }, original, false);
      const after = await actions.extractPackageFile(bumped, row.file, {});
      assert.equal(after.deps[upgrade.depIndex].currentValue, "v7.0.2");
      assert.equal(
        after.deps[upgrade.depIndex].currentDigest,
        newDigest,
        "Action SHA and exact release comment advance together",
      );
    }
  }
  const [binaryMajor, binaryMinor, binaryPatch] = binaryPin.slice(1).split(".");
  const binaryReplacement = `=${binaryMajor}.${binaryMinor}.${BigInt(binaryPatch) + 1n}`;
  assert.notEqual(binaryReplacement, binaryPin);
  await fs.writeFile(path.join(scratch, binaryFile), binaryOriginal);
  const binaryUpgrade = {
    ...binaryRow.extraction,
    ...binaryRow.dep,
    manager: "cargo",
    packageFile: binaryFile,
    depIndex: binaryRow.extraction.deps.indexOf(binaryRow.dep),
    newValue: binaryReplacement,
  };
  const binaryUpdated = await doAutoReplace(binaryUpgrade, binaryOriginal, false);
  assert.notEqual(binaryUpdated, binaryOriginal, "actual Cargo replacement advances the binary pin");
  const updatedBinaryLine = binaryLine.replace(
    binaryVersionField,
    `${binaryVersionPrefix}${binaryReplacement}`,
  );
  assert.equal(
    binaryUpdated,
    binaryOriginal.replace(binaryLine, () => updatedBinaryLine),
    "Cargo replacement changes only the exact base64 version",
  );
  const binaryAfter = new Map([[binaryFile, binaryUpdated]]);
  ownership(await inventory(binaryAfter), expected(binaryAfter));
  const absentBinary = binaryOriginal.replace(`${binaryLine}\n`, "");
  assert.notEqual(
    absentBinary,
    binaryOriginal,
    "the missing base64 fixture must remove its declaration",
  );
  await fs.writeFile(path.join(scratch, binaryFile), absentBinary);
  assert.equal(
    await doAutoReplace(binaryUpgrade, absentBinary, false),
    absentBinary,
    "replacement refuses a missing dependency instead of modifying another pin",
  );
  const rendererRow = actual.find((row) => row.dep.depName === "nix");
  const rendererOriginal = files.get(rendererRow.file);
  // This synthetic target stays in the scratch manifest and always differs from the source pin.
  const rendererTestTarget = `${rendererRow.dep.currentValue}-renovate-test`;
  await fs.writeFile(path.join(scratch, rendererRow.file), rendererOriginal);
  const rendererUpgrade = {
    ...rendererRow.extraction,
    ...rendererRow.dep,
    manager: "cargo",
    packageFile: rendererRow.file,
    depIndex: rendererRow.extraction.deps.indexOf(rendererRow.dep),
    newValue: rendererTestTarget,
  };
  const rendererUpdated = await doAutoReplace(rendererUpgrade, rendererOriginal, false);
  assert(rendererUpdated && rendererUpdated !== rendererOriginal);
  const rendererAfter = await cargo.extractPackageFile(rendererUpdated, rendererRow.file, {});
  assert.equal(rendererAfter.deps[rendererUpgrade.depIndex].currentValue, rendererTestTarget);
  assert(
    rendererUpdated.includes(
      'features = ["ptrace", "process", "signal", "user", "fs", "time"], optional = true',
    ),
  );
  const absentRenderer = rendererOriginal.replace(/^nix =.*\n/m, "");
  await fs.writeFile(path.join(scratch, rendererRow.file), absentRenderer);
  assert.equal(await doAutoReplace(rendererUpgrade, absentRenderer, false), absentRenderer);
  const originalImage = selectedSource.pin;
  const [toolMajor, toolMinor, toolPatch] = toolVersion.split(".");
  const nextToolVersion = `${toolMajor}.${toolMinor}.${Number(toolPatch) + 1}`;
  await fs.mkdir(path.join(scratch, path.dirname(imageRow.file)), {
    recursive: true,
  });
  for (const newValue of [toolVersion, nextToolVersion]) {
    await fs.writeFile(path.join(scratch, imageRow.file), originalImage);
    const newDigest = "sha256:" + "a".repeat(64);
    const updated = await doAutoReplace(
      {
        ...imageRow.extraction,
        ...imageRow.dep,
        manager: "regex",
        packageFile: imageRow.file,
        depIndex: 0,
        newValue,
        newDigest,
        ...imageRow.definition,
      },
      originalImage,
      false,
    );
    const after = custom.extractPackageFile(updated, imageRow.file, imageRow.definition);
    assert.equal(
      after.deps[0].currentValue,
      newValue,
      "actual image replacement handles tag changes and digest-only updates",
    );
    assert.equal(
      after.deps[0].currentDigest,
      newDigest,
      "image tag/digest remain a coupled immutable pair",
    );
  }
} finally {
  GlobalConfig.set({ localDir: root });
  await fs.rm(scratch, { recursive: true, force: true });
}

// The shared reusable-workflow pins and matching inputs have exclusive updater spans.
const sharedInterfaceNames = [
  "shared-rust-ci",
  "shared-rust-dependencies",
  "shared-rust-semver",
  "shared-release-prepare",
  "shared-release-validation",
  "shared-release-inventory",
  "shared-dependency-eligibility",
  "shared-dependency-wait",
];
const interfaceFile = ".github/workflows/shared-interface-fixture.yml";
let interfaceText =
  "---\njobs:\n" +
  sharedInterfaceNames
    .map(
      (name, index) =>
        `  check${index}:\n    uses: Strukturpiloten/boxferry/.github/workflows/${name}.yml@${manifest.revision} # automation-v1 interface v1\n    with:\n      ${name === "shared-dependency-eligibility" ? "automation-sha" : "automation_sha"}: ${manifest.revision}\n`,
    )
    .join("");
const interfaceFiles = new Map([[interfaceFile, interfaceText]]);
const interfaceRows = await inventory(interfaceFiles);
ownership(interfaceRows, expected(interfaceFiles));
assert.equal(
  interfaceRows.filter((row) => row.manager === "github-actions").length,
  sharedInterfaceNames.length,
);
assert.equal(
  interfaceRows.filter((row) => row.manager === "custom.regex").length,
  sharedInterfaceNames.length,
);
const interfaceScratch = await fs.mkdtemp(
  path.join(os.tmpdir(), "kubernetes-lens-shared-interface-"),
);
try {
  GlobalConfig.set({ localDir: interfaceScratch });
  await fs.mkdir(path.join(interfaceScratch, ".github/workflows"), { recursive: true });
  for (const row of interfaceRows) {
    await fs.writeFile(path.join(interfaceScratch, interfaceFile), interfaceText);
    const updated = await doAutoReplace(
      {
        ...row.extraction,
        ...row.dep,
        manager: row.manager === "custom.regex" ? "regex" : row.manager,
        packageFile: interfaceFile,
        depIndex: row.extraction.deps.indexOf(row.dep),
        newDigest: "d".repeat(40),
        newValue: "automation-v1",
      },
      interfaceText,
      false,
    );
    assert(updated, "native replacement must retain the complete workflow fixture");
    interfaceText = updated;
  }
  const replaced = new Map([[interfaceFile, interfaceText]]);
  const after = await inventory(replaced);
  ownership(after, expected(replaced));
  assert.equal(after.length, 2 * sharedInterfaceNames.length);
  assert(after.every((row) => row.dep.currentDigest === "d".repeat(40)));
  assert(after.every((row) => row.dep.currentValue === "automation-v1"));
} finally {
  GlobalConfig.set({ localDir: root });
  await fs.rm(interfaceScratch, { recursive: true, force: true });
}

async function policy(dep, cfg = effectiveConfig) {
  return applyPackageRules(
    { ...cfg, ...dep, packageName: dep.packageName ?? dep.depName },
    "update",
  );
}
function assertNoAgeHold(value) {
  assert(
    value === null || value === "0 days",
    "native explicit zero-age policy must not hold first-party updates",
  );
}
function assertAutomatic(value) {
  assert.equal(value.automerge, true, "required checks replace manual dependency review");
  assert.equal(value.dependencyDashboardApproval, false, "no hidden Dashboard approval gate");
}
for (const updateType of ["major", "minor", "patch", "pin", "digest", "pinDigest"]) {
  const coveragePolicy = await policy({
    ...coverageRow.dep,
    manager: coverageRow.manager,
    packageFile: coverageFile,
    updateType,
  });
  assert.notEqual(coveragePolicy.enabled, false);
  assertAutomatic(coveragePolicy);
  assert.equal(coveragePolicy.minimumReleaseAge, "3 days");
  for (const [name, groupName] of [
    ["jiff-tzdb", "Native timezone data"],
    ["base64", "Native binary codecs"],
    ...rendererPins.map((name) => [name, "Supervised renderer dependencies"]),
  ]) {
    const result = await policy({
      manager: "cargo",
      datasource: "crate",
      depName: name,
      updateType,
    });
    assertAutomatic(result);
    assert.equal(result.groupName, groupName);
    assert.equal(result.minimumReleaseAge, "3 days");
  }
  const normal = await policy({
    manager: "cargo",
    datasource: "crate",
    depName: "serde",
    updateType,
  });
  assertAutomatic(normal);
  assert.equal(normal.minimumReleaseAge, "3 days");
  if (updateType !== "major") assert.equal(normal.groupName, "Rust dependencies");
  const compiler = await policy({
    manager: "rust-toolchain",
    datasource: "rust-version",
    depName: "rust",
    updateType,
  });
  assertAutomatic(compiler);
  assert.equal(compiler.groupName, "Rust toolchain");
  for (const row of [
    ...actual.filter((row) => ["github-digest", "github-runners"].includes(row.dep.datasource)),
    imageRow,
  ]) {
    const result = await policy({
      ...row.dep,
      manager: row.manager,
      packageFile: row.file,
      updateType,
    });
    assertAutomatic(result);
    if (row.dep.datasource === "github-digest") assertNoAgeHold(result.minimumReleaseAge);
    else assert.equal(result.minimumReleaseAge, "3 days");
    assert.equal(
      result.groupName,
      row.dep.datasource === "github-digest"
        ? "Shared BoxFerry automation"
        : row.dep.datasource === "docker"
          ? "Renovate native test runtime"
          : "GitHub-hosted runners",
    );
    if (row === imageRow) {
      assert.equal(result.pinDigests, true);
      assert.equal(result.minimumReleaseAgeBehaviour, "timestamp-optional");
      const movedImage = await policy({
        ...row.dep,
        manager: row.manager,
        packageFile: "another/renovate-runtime.json",
        updateType,
      });
      assert.notEqual(movedImage.minimumReleaseAgeBehaviour, "timestamp-optional");
    }
  }
}
for (const name of [
  "compose-lens",
  "podman-lens",
  "quadlet-lens",
  "docker-lens",
  "kubernetes-lens",
  "boxferry",
]) {
  const firstParty = await policy({
    manager: "cargo",
    datasource: "crate",
    depName: name,
    updateType: "major",
  });
  assertAutomatic(firstParty);
  assertNoAgeHold(firstParty.minimumReleaseAge);
  assert.equal(firstParty.groupName, "First-party Rust releases");
}
const lookalike = await policy({
  manager: "cargo",
  datasource: "crate",
  depName: "boxferry-lookalike",
  updateType: "patch",
});
assert.equal(lookalike.minimumReleaseAge, "3 days");
const derivedNode = await policy({
  manager: "github-actions",
  datasource: "github-releases",
  depName: "node",
  packageName: "actions/node-versions",
  depType: "uses-with",
  updateType: "patch",
});
assert.equal(derivedNode.enabled, false, "shared Node inventory retains sole ownership");
const actionPolicy = await policy({
  manager: "github-actions",
  datasource: "github-tags",
  depName: "actions/checkout",
  depType: "action",
  updateType: "patch",
});
assertAutomatic(actionPolicy);
assert.equal(actionPolicy.pinDigests, true);
assert.equal(actionPolicy.groupName, "GitHub Actions");
const lockPolicy = await policy({
  manager: "cargo",
  depName: "serde",
  updateType: "lockFileMaintenance",
});
assertAutomatic(lockPolicy);
assertNoAgeHold(lockPolicy.minimumReleaseAge);
const manualRegression = structuredClone(effectiveConfig);
manualRegression.packageRules.push({
  matchManagers: ["cargo"],
  dependencyDashboardApproval: true,
  automerge: false,
});
const regressed = await policy(
  { manager: "cargo", datasource: "crate", depName: "base64", updateType: "patch" },
  manualRegression,
);
assert.throws(() => assertAutomatic(regressed), "a late manual-review override must be caught");
const ageRegression = structuredClone(effectiveConfig);
ageRegression.packageRules.push({ matchManagers: ["cargo"], minimumReleaseAge: "0 days" });
const prematurelyReleased = await policy(
  { manager: "cargo", datasource: "crate", depName: "serde", updateType: "patch" },
  ageRegression,
);
assert.throws(() => assert.equal(prematurelyReleased.minimumReleaseAge, "3 days"));
const eligibilityEventGuard =
  "github.event_name == 'schedule' || " +
  "(github.event_name == 'workflow_run' && " +
  "(github.event.workflow_run.event == 'pull_request' || " +
  "github.event.workflow_run.event == 'merge_group'))";
function validateTrustedListener(content) {
  const listener = parse(content);
  assert.deepEqual(Object.keys(listener.on).sort(), ["schedule", "workflow_run"]);
  assert.deepEqual(listener.on.workflow_run.workflows, ["CI"]);
  assert.deepEqual(listener.on.workflow_run.types, ["requested", "completed"]);
  assert.deepEqual(listener.permissions, {
    contents: "read",
    actions: "write",
    "pull-requests": "read",
    statuses: "write",
  });
  assert.deepEqual(Object.keys(listener.jobs), ["eligibility"]);
  assert.deepEqual(Object.keys(listener.jobs.eligibility).sort(), [
    "if",
    "name",
    "permissions",
    "uses",
    "with",
  ]);
  assert.equal(listener.jobs.eligibility.name, "Trusted dependency metadata");
  assert.deepEqual(listener.jobs.eligibility.permissions, {
    actions: "write",
    checks: "read",
    contents: "read",
    "pull-requests": "write",
    statuses: "write",
  });
  assert.equal(listener.jobs.eligibility.if, eligibilityEventGuard);
  assert.equal(
    listener.jobs.eligibility.uses,
    `Strukturpiloten/boxferry/.github/workflows/shared-dependency-eligibility.yml@${manifest.revision}`,
  );
  assert.deepEqual(listener.jobs.eligibility.with, { "automation-sha": manifest.revision });
}
const serviceFile = ".github/workflows/dependency-eligibility.yml";
const serviceText = files.get(serviceFile);
validateTrustedListener(serviceText);
const service = parse(serviceText);
const missingPermissions = structuredClone(service);
delete missingPermissions.jobs.eligibility.permissions;
assert.throws(() => validateTrustedListener(JSON.stringify(missingPermissions)));
const extraPermission = structuredClone(service);
extraPermission.jobs.eligibility.permissions.issues = "write";
assert.throws(() => validateTrustedListener(JSON.stringify(extraPermission)));
for (const [scope, level] of Object.entries(service.jobs.eligibility.permissions)) {
  const missingScope = structuredClone(service);
  delete missingScope.jobs.eligibility.permissions[scope];
  assert.throws(
    () => validateTrustedListener(JSON.stringify(missingScope)),
    `missing listener job permission ${scope} must be rejected`,
  );
  const wrongLevel = structuredClone(service);
  wrongLevel.jobs.eligibility.permissions[scope] = level === "read" ? "write" : "read";
  assert.throws(
    () => validateTrustedListener(JSON.stringify(wrongLevel)),
    `wrong listener job permission ${scope} must be rejected`,
  );
}
for (const mutation of [
  serviceText.replace("  workflow_run:", "  pull_request_target:"),
  serviceText.replace("  workflow_run:", "  pull_request:"),
  serviceText.replace("  workflow_run:", "  merge_group:"),
  serviceText.replace("@" + manifest.revision, "@main"),
  serviceText.replace("automation-sha: " + manifest.revision, "automation-sha: " + "d".repeat(40)),
  serviceText.replace("  contents: read", "  contents: write"),
  serviceText.replace("    workflows: [CI]", "    workflows: [Renamed CI]"),
  serviceText.replace(/^    if: >-\n(?:      .+\n)+/m, ""),
  serviceText.replace("github.event_name == 'schedule' ||", "true ||"),
  serviceText.replace("github.event_name == 'schedule' ||", "github.event_name == 'schedule' &&"),
  serviceText.replace("github.event.workflow_run.event == 'pull_request'", "true"),
  serviceText.replace(
    "github.event.workflow_run.event == 'merge_group'",
    "github.event.workflow_run.event == 'push'",
  ),
  serviceText.replace("    uses:", "    continue-on-error: true\n    uses:"),
  serviceText.replace("    uses:", "    steps: []\n    uses:"),
])
  assert.throws(() => validateTrustedListener(mutation));

// Owned VM image: actual selected-engine projection, tuple update and age refusal.
const vmFile = "scripts/kind-vm-image.json";
const vmText = files.get(vmFile);
const vmPin = JSON.parse(vmText);

// ADR0101: reviewed compatibility metadata, never another image/tool manager.
const liveFactsFile = "scripts/fixtures/owned-live-resource-envelope-source-facts-v1.json";
const liveSchemaFile = "scripts/fixtures/owned-live-resource-envelope-source-facts-v1.schema.json";
const liveFactsText = await fs.readFile(path.join(root, liveFactsFile), "utf8");
const liveSchemaText = await fs.readFile(path.join(root, liveSchemaFile), "utf8");
const liveFacts = JSON.parse(liveFactsText);
const liveSchema = JSON.parse(liveSchemaText);
assert.deepEqual(liveSchema.const, liveFacts);
assert.equal(liveFacts.resource_profile, "owned-vm-live-v1");
const { owner: liveImageOwner, ...liveImageAnchor } = liveFacts.canonical_image;
assert.equal(liveImageOwner, vmFile);
assert.deepEqual(
  liveImageAnchor,
  vmPin,
  "canonical FCOS changes require fresh compatibility review",
);
assert.deepEqual(
  await inventory(
    new Map([
      [liveFactsFile, liveFactsText],
      [liveSchemaFile, liveSchemaText],
    ]),
  ),
  [],
);
for (const manager of config.customManagers)
  assert(
    !manager.managerFilePatterns.some(
      (pattern) =>
        matchRegexOrGlob(liveFactsFile, pattern) || matchRegexOrGlob(liveSchemaFile, pattern),
    ),
    "compatibility anchors must not become duplicate operational pin owners",
  );
assert.equal(BigInt(liveFacts.theorem.aggregate_upper), 2n ** 48n);
assert(BigInt(liveFacts.theorem.aggregate_upper) < 32767n * 9999999999n);

const vmManager = config.customManagers.find(
  (m) =>
    m.customType === "regex" && m.managerFilePatterns.includes("/^scripts/kind-vm-image\\.json$/"),
);
assert(vmManager, "VM image must have exactly one exact-path owner");
const vmRows = actual.filter((r) => r.file === vmFile);
assert.equal(vmRows.length, 1);
const vmRow = vmRows[0];
assert.equal(vmRow.manager, "custom.regex");
for (const manager of config.enabledManagers.filter((name) => name !== "custom.regex")) {
  assert(
    ["cargo", "github-actions", "rust-toolchain", "pep621", "pyenv"].includes(manager),
    "new enabled manager requires actual VM ownership review",
  );
  const native = await load(`modules/manager/${manager}/index.js`);
  const patterns = [
    ...native.defaultConfig.managerFilePatterns,
    ...(effectiveConfig[manager]?.managerFilePatterns ?? []),
  ];
  assert(
    !patterns.some((pattern) => matchRegexOrGlob(vmFile, pattern)),
    `${manager} actual default/configured patterns must not overlap VM owner`,
  );
}

const vmDatasource = vmRow.dep.datasource;
const vmName = vmRow.dep.depName;
const vmConfigName = vmDatasource.replace("custom.", "");
assert.equal(
  config.customDatasources[vmConfigName].defaultRegistryUrlTemplate,
  "https://builds.coreos.fedoraproject.org/streams/stable.json",
);
assert.equal(config.minimumReleaseAge, "3 days");
for (const mutation of [
  vmText.replace('"schema":', '"other":'),
  vmText.replace(vmPin.release, "44.20260928.3"),
  vmText.replace(vmPin.release, "44.20260928.3.2-extra"),
  vmText.replace(vmPin.archive_sha256, "a".repeat(63)),
  vmText.replace(vmPin.archive_sha256, "A".repeat(64)),
  vmText.replace('"archive_sha256":', '"other":'),
  vmText.replace(/\n?}\s*$/, ', "extra": true }'),
]) {
  const input = new Map(files);
  input.set(vmFile, mutation);
  assert.equal((await inventory(input)).filter((r) => r.file === vmFile).length, 0);
}
const missingVm = new Map(files);
missingVm.delete(vmFile);
const missingVmInventory = await inventory(missingVm);
assert.throws(() => ownership(missingVmInventory));
for (const wrongFile of [
  "scripts/moved-kind-vm-image.json",
  "fixtures/kind-vm-image.json",
  "docs/evidence/kind-vm-image.json",
  "docs/compatibility/kind-vm-image.json",
  "schemas/capabilities/kind-vm-image.json",
]) {
  assert.deepEqual(await inventory(new Map([[wrongFile, vmText]])), []);
}
const doubledVm = structuredClone(config);
doubledVm.customManagers.push(structuredClone(vmManager));
const doubledVmInventory = await inventory(files, doubledVm);
assert.throws(() => ownership(doubledVmInventory));
const missingVmManager = structuredClone(config);
missingVmManager.customManagers = missingVmManager.customManagers.filter(
  (m) => !m.managerFilePatterns.includes("/^scripts/kind-vm-image\\.json$/"),
);
const missingVmOwnerInventory = await inventory(files, missingVmManager);
assert.throws(() => ownership(missingVmOwnerInventory));
const vmNoDatasource = structuredClone(vmManager);
delete vmNoDatasource.datasourceTemplate;
assert.equal(custom.extractPackageFile(vmText, vmFile, vmNoDatasource), null);
const { CustomDatasource } = await load("modules/datasource/custom/index.js");
const { get: versioning } = await load("modules/versioning/index.js");
const { getConfig: renovateDefaults } = await load("config/defaults.js");
assert.equal(renovateDefaults().internalChecksFilter, "strict");
const { resolveUpdateDigests } = await load("workers/repository/process/lookup/digest.js");
const vmVersioning = versioning(vmManager.versioningTemplate);
for (const [older, newer] of [
  ["44.20260928.3.2", "44.20260928.3.10"],
  ["44.20260928.3.10", "44.20260928.4.0"],
  ["44.20260928.9.9", "44.20261001.1.0"],
  ["44.20261001.9.9", "45.20260101.1.0"],
]) {
  assert(vmVersioning.isGreaterThan(newer, older));
  assert(!vmVersioning.isGreaterThan(older, newer));
}
for (const invalid of ["44.20260928.3", "44.20260928.3.2.1", "latest", "v44.20260928.3.2"])
  assert.equal(vmVersioning.isValid(invalid), false);
function stream(version = "44.20260928.3.10", digest = "b".repeat(64)) {
  return {
    stream: "stable",
    metadata: { "last-modified": "2000-01-01T00:00:00Z" },
    architectures: {
      x86_64: {
        artifacts: {
          qemu: {
            release: version,
            formats: {
              "qcow2.xz": { disk: { sha256: digest, "uncompressed-sha256": "c".repeat(64) } },
            },
          },
        },
      },
      aarch64: {
        artifacts: {
          qemu: {
            release: "999.1.1.1",
            formats: {
              "qcow2.xz": { disk: { sha256: "d".repeat(64) } },
            },
          },
        },
      },
    },
  };
}
async function projectVm(input, overrides = {}) {
  const datasource = new CustomDatasource();
  let calls = 0;
  // Only transport is substituted: actual custom datasource JSONata + schema run.
  datasource.http.getJsonUnchecked = async (url) => {
    assert.equal(url, config.customDatasources[vmConfigName].defaultRegistryUrlTemplate);
    calls++;
    return { body: structuredClone(input) };
  };
  const result = await datasource.getReleases({
    datasource: vmDatasource,
    packageName: vmName,
    currentValue: vmPin.release,
    customDatasources: config.customDatasources,
    ...overrides,
  });
  assert.equal(calls, 1);
  return { result, datasource };
}
const absentVmDatasource = new CustomDatasource();
assert.equal(
  await absentVmDatasource.getReleases({
    datasource: vmDatasource,
    packageName: vmName,
    currentValue: vmPin.release,
    customDatasources: {},
  }),
  null,
  "missing configured datasource must not offer releases",
);
const projected = await projectVm(stream());
assert.equal(projected.result.releases.length, 1);
assert.equal(projected.result.releases[0].version, "44.20260928.3.10");
assert.equal(projected.result.releases[0].newDigest, "b".repeat(64));
assert.equal(
  projected.result.releases[0].releaseTimestamp,
  null,
  "stream modification/build time must never become publication time",
);
assert.equal(
  await projected.datasource.getDigest({}, "44.20260928.3.10"),
  null,
  "custom fallback does not resolve digests; release.newDigest is required",
);
for (const mutate of [
  (s) => {
    delete s.architectures.x86_64;
  },
  (s) => {
    delete s.architectures.x86_64.artifacts.qemu.formats["qcow2.xz"].disk.sha256;
  },
  (s) => {
    s.architectures.x86_64.artifacts.qemu.formats["qcow2.xz"].disk.sha256 = "a".repeat(63);
  },
  (s) => {
    s.architectures.x86_64.artifacts.qemu.release = "44.1.2";
  },
  (s) => {
    s.stream = "testing";
  },
]) {
  const input = stream();
  mutate(input);
  const { result } = await projectVm(input);
  assert.deepEqual(
    result?.releases ?? [],
    [],
    "malformed/other-stream metadata must not offer an image",
  );
}
// This exact image is a qualified conformance target, not a routine upgrade candidate.
const fixedVmRule = effectiveConfig.packageRules.find(
  (rule) => rule.groupName === "Owned kind VM image",
);
assert.deepEqual(fixedVmRule.matchFileNames, [vmFile]);
assert.equal(fixedVmRule.enabled, false);
for (const updateType of ["major", "minor", "patch", "pin", "digest", "pinDigest"]) {
  const effective = await policy({
    ...vmRow.dep,
    manager: vmRow.manager,
    packageFile: vmFile,
    currentVersion: vmPin.release,
    updateType,
  });
  assert.equal(effective.enabled, false, "qualified FCOS target must stay fixed for this overhaul");
  assert.equal(
    effective.dependencyDashboardApproval,
    false,
    "a fixed target is not a manual PR approval gate",
  );
}
for (const different of [
  { packageFile: "scripts/another-vm-image.json" },
  { depName: "another-qualified-image" },
  { datasource: "docker" },
  { manager: "cargo" },
]) {
  const unrelated = await policy({
    ...vmRow.dep,
    manager: vmRow.manager,
    packageFile: vmFile,
    updateType: "patch",
    ...different,
  });
  assert.notEqual(
    unrelated.enabled,
    false,
    "fixed-target exclusion must not spread to other software",
  );
}
const vmEffective = await policy({
  ...vmRow.dep,
  manager: vmRow.manager,
  packageFile: vmFile,
  currentVersion: vmPin.release,
  updateType: "patch",
});
// Retain atomic source/digest projection tests for a separately authorized future qualification.
const resolved = { warnings: [], updates: [{ newValue: "44.20260928.3.10", updateType: "patch" }] };
await resolveUpdateDigests(vmEffective, resolved, projected.result);
assert.equal(
  resolved.updates[0].newDigest,
  "b".repeat(64),
  "actual update lookup consumes projected release digest without custom fallback",
);
assert.deepEqual(resolved.warnings, []);
const vmScratch = await fs.mkdtemp(path.join(os.tmpdir(), "kubernetes-lens-vm-renovate-"));
try {
  GlobalConfig.set({ localDir: vmScratch });
  await fs.mkdir(path.join(vmScratch, "scripts"));
  for (const newValue of ["44.20260928.3.10", vmPin.release]) {
    await fs.writeFile(path.join(vmScratch, vmFile), vmText);
    const updated = await doAutoReplace(
      {
        ...vmRow.extraction,
        ...vmRow.dep,
        manager: "regex",
        packageFile: vmFile,
        depIndex: 0,
        newValue,
        newDigest: resolved.updates[0].newDigest,
      },
      vmText,
      false,
    );
    assert(updated && updated !== vmText);
    assert.deepEqual(JSON.parse(updated), {
      schema: vmPin.schema,
      release: newValue,
      archive_sha256: "b".repeat(64),
    });
    const after = custom.extractPackageFile(updated, vmFile, vmManager);
    assert.equal(after.deps.length, 1);
    assert.equal(after.deps[0].currentValue, newValue);
    assert.equal(after.deps[0].currentDigest, "b".repeat(64));
  }
} finally {
  GlobalConfig.set({ localDir: root });
  await fs.rm(vmScratch, { recursive: true, force: true });
}
const unfreezing = structuredClone(effectiveConfig);
unfreezing.packageRules.push({
  matchManagers: ["custom.regex"],
  matchPackageNames: [vmName],
  matchFileNames: [vmFile],
  enabled: true,
});
const unfrozen = await policy(
  { ...vmRow.dep, manager: vmRow.manager, packageFile: vmFile, updateType: "patch" },
  unfreezing,
);
assert.throws(
  () => assert.equal(unfrozen.enabled, false),
  "a late rule cannot silently unfreeze the qualified conformance target",
);

console.log(
  `Renovate ${toolVersion}: RE2 available; ${actual.length} actual pins with exclusive owners; extraction, replacement, rule-order and mutation regressions passed.`,
);
