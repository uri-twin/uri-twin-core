import assert from "node:assert/strict";
import test from "node:test";

import {
  composeMap,
  defineCapability,
  EXECUTION_POLICY,
  resolveIntent,
} from "../src/capability.mjs";

function baseline() {
  return {
    twin_family: "demo",
    version: "1",
    capabilities: [
      defineCapability({
        id: "demo.auth",
        twinFamily: "demo",
        effect: "query",
        transport: "rest",
        requiresCredentials: ["demo-admin-key"],
        providedBy: [{connector: "urirun-connector-demo", uri: "demo://host/auth/query/probe"}],
      }),
      defineCapability({
        id: "demo.publish",
        twinFamily: "demo",
        effect: "command",
        transport: "sftp",
        risk: "R2",
        requiresCredentials: ["demo-sftp-user"],
        requiresCapabilities: ["demo.auth"],
        providedBy: [{connector: "urirun-connector-demo", uri: "demo://host/site/command/publish"}],
      }),
      defineCapability({
        id: "demo.ssl",
        twinFamily: "demo",
        effect: "command",
        transport: "extension",
        requiresFeatureFlags: ["has_ssl_extension"],
        providedBy: [{connector: "urirun-connector-demo", uri: "demo://host/ssl/command/issue"}],
      }),
    ],
  };
}

const ALL_CREDENTIALS = ["demo-admin-key", "demo-sftp-user"];

test("defineCapability rejects a malformed identifier, effect or missing provider", () => {
  const valid = {id: "demo.a", twinFamily: "demo", effect: "query", transport: "rest",
    providedBy: [{connector: "c", uri: "demo://host/a/query/b"}]};
  assert.doesNotThrow(() => defineCapability(valid));
  assert.throws(() => defineCapability({...valid, id: "Demo.A"}), /capability_id_invalid/);
  assert.throws(() => defineCapability({...valid, effect: "mutate"}), /capability_effect_invalid/);
  assert.throws(() => defineCapability({...valid, providedBy: []}), /capability_provider_required/);
});

test("composeMap marks everything executable when present and credentialed", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
  });

  assert.equal(map.capabilities.every((c) => c.execution_policy === EXECUTION_POLICY.EXECUTABLE), true);
  assert.match(map.map_hash, /^sha256:[a-f0-9]{64}$/);
});

test("composeMap names the missing credential instead of failing opaquely", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ["demo-admin-key"],
    instanceId: "panel-1",
  });

  const publish = map.capabilities.find((c) => c.id === "demo.publish");
  assert.equal(publish.execution_policy, EXECUTION_POLICY.CREDENTIAL_MISSING);
  assert.deepEqual(publish.blockers, [{kind: "credential_missing", detail: "demo-sftp-user"}]);
});

test("composeMap reports an off feature flag as absent, not as a credential problem", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {}},
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
  });

  const ssl = map.capabilities.find((c) => c.id === "demo.ssl");
  assert.equal(ssl.execution_policy, EXECUTION_POLICY.ABSENT);
  assert.deepEqual(ssl.blockers, [{kind: "feature_flag_off", detail: "has_ssl_extension"}]);
});

test("composeMap keeps an installed but unreviewed capability at discovery-only", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}, capabilities: {"demo.publish": "discovery-only"}},
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
  });

  const publish = map.capabilities.find((c) => c.id === "demo.publish");
  assert.equal(publish.execution_policy, EXECUTION_POLICY.DISCOVERY_ONLY);
  assert.deepEqual(publish.blockers, [{kind: "no_reviewed_profile", detail: "demo.publish"}]);
});

test("composeMap propagates an unmet dependency to the dependent capability", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ["demo-sftp-user"],
    instanceId: "panel-1",
  });

  const publish = map.capabilities.find((c) => c.id === "demo.publish");
  assert.equal(publish.execution_policy, EXECUTION_POLICY.CREDENTIAL_MISSING);
  assert.ok(publish.blockers.some((b) => b.kind === "dependency_unmet" && b.detail === "demo.auth"));
});

test("resolveIntent returns an ordered plan with dependencies first", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
  });

  const result = resolveIntent(map, {intent: "publish-site", requires: ["demo.publish"]});

  assert.equal(result.resolved, true);
  assert.equal(result.gap, null);
  assert.deepEqual(result.plan.map((step) => step.capability), ["demo.auth", "demo.publish"]);
  assert.equal(result.plan[1].connector, "urirun-connector-demo");
});

test("resolveIntent reports the deepest unmet precondition, not the surface one", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: [],
    instanceId: "panel-1",
  });

  const result = resolveIntent(map, {intent: "publish-site", requires: ["demo.publish"]});

  assert.equal(result.resolved, false);
  assert.deepEqual(result.plan, []);
  // demo.auth is the dependency; its credential is the thing to fix first.
  assert.equal(result.gap.capability, "demo.auth");
  assert.equal(result.gap.kind, "credential_missing");
  assert.equal(result.gap.detail, "demo-admin-key");
});

test("resolveIntent flags an unknown capability rather than silently skipping it", () => {
  const map = composeMap({baseline: baseline(), credentials: ALL_CREDENTIALS, instanceId: "panel-1"});
  const result = resolveIntent(map, {intent: "x", requires: ["demo.absent"]});

  assert.equal(result.resolved, false);
  assert.equal(result.gap.kind, "capability_unknown");
  assert.equal(result.gap.detail, "demo.absent");
});

test("resolveIntent does not repeat a shared dependency across requirements", () => {
  const map = composeMap({
    baseline: baseline(),
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
  });

  const result = resolveIntent(map, {intent: "x", requires: ["demo.auth", "demo.publish"]});

  assert.equal(result.resolved, true);
  assert.deepEqual(result.plan.map((step) => step.capability), ["demo.auth", "demo.publish"]);
});

test("composeMap refuses to build without a baseline", () => {
  assert.throws(() => composeMap({baseline: {capabilities: []}, instanceId: "x"}), /map_baseline_required/);
});
