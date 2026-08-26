import assert from "node:assert/strict";
import test from "node:test";

import {
  canonicalCapabilityEntry,
  CANONICAL_ENTRY_KEYS,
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
  assert.throws(() => defineCapability({...valid, producesCredentials: ["contains space"]}), /produced_credential_handle_invalid/);
});

test("resolveIntent can consume a credential produced by an earlier reviewed capability", () => {
  const credentialBaseline = {
    twin_family: "demo",
    version: "2",
    capabilities: [
      defineCapability({
        id: "demo.credential.provision",
        twinFamily: "demo",
        effect: "command",
        transport: "api",
        requiresCredentials: ["demo-admin-key"],
        producesCredentials: ["demo-sftp-user"],
        providedBy: [{connector: "urirun-connector-demo", uri: "demo://host/credential/command/ensure"}],
      }),
      defineCapability({
        id: "demo.publish",
        twinFamily: "demo",
        effect: "command",
        transport: "sftp",
        requiresCredentials: ["demo-sftp-user"],
        requiresCapabilities: ["demo.credential.provision"],
        providedBy: [{connector: "urirun-connector-demo", uri: "demo://host/site/command/publish"}],
      }),
    ],
  };
  const map = composeMap({baseline: credentialBaseline, credentials: ["demo-admin-key"], instanceId: "panel-1"});
  const result = resolveIntent(map, {intent: "provision-and-publish", requires: ["demo.publish"]});

  assert.equal(result.resolved, true);
  assert.deepEqual(result.plan.map((step) => step.capability), ["demo.credential.provision", "demo.publish"]);
  assert.deepEqual(result.plan[0].produces_credentials, ["demo-sftp-user"]);
});

test("credential production does not bypass the producer's own missing authority", () => {
  const credentialBaseline = {
    twin_family: "demo",
    version: "2",
    capabilities: [
      defineCapability({
        id: "demo.credential.provision", twinFamily: "demo", effect: "command", transport: "api",
        requiresCredentials: ["demo-admin-key"], producesCredentials: ["demo-sftp-user"],
        providedBy: [{connector: "c", uri: "demo://host/credential/command/ensure"}],
      }),
      defineCapability({
        id: "demo.publish", twinFamily: "demo", effect: "command", transport: "sftp",
        requiresCredentials: ["demo-sftp-user"], requiresCapabilities: ["demo.credential.provision"],
        providedBy: [{connector: "c", uri: "demo://host/site/command/publish"}],
      }),
    ],
  };
  const result = resolveIntent(
    composeMap({baseline: credentialBaseline, credentials: [], instanceId: "panel-1"}),
    {intent: "provision-and-publish", requires: ["demo.publish"]},
  );
  assert.equal(result.resolved, false);
  assert.equal(result.gap.capability, "demo.credential.provision");
  assert.equal(result.gap.detail, "demo-admin-key");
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

test("composeMap selects a provider whose connector, route and environment binding are available", () => {
  const multiProvider = {
    twin_family: "demo",
    version: "2",
    capabilities: [defineCapability({
      id: "dns.records.apply",
      twinFamily: "demo",
      effect: "command",
      transport: "api",
      providedBy: [
        {
          connector: "urirun-connector-plesk",
          uri: "plesk://host/dns/command/reconcile",
          requiresBindings: {dns_management_plane: "plesk"},
        },
        {
          connector: "urirun-connector-namecheap-dns",
          uri: "dns://host/records/command/apply",
          requiresCredentials: ["namecheap-dns-api"],
          requiresBindings: {dns_management_plane: "namecheap"},
        },
      ],
    })],
  };
  const map = composeMap({
    baseline: multiProvider,
    credentials: ["namecheap-dns-api"],
    instanceId: "panel-1",
    observed: {
      bindings: {dns_management_plane: "namecheap"},
      connectors: ["urirun-connector-namecheap-dns"],
      routes: ["dns://host/records/command/apply"],
    },
  });

  const result = resolveIntent(map, {intent: "dns", requires: ["dns.records.apply"]});
  assert.equal(result.resolved, true);
  assert.equal(result.plan[0].connector, "urirun-connector-namecheap-dns");
  assert.equal(result.plan[0].uri, "dns://host/records/command/apply");
});

test("composeMap rejects a reviewed provider when its route is not loaded", () => {
  const value = baseline();
  const map = composeMap({
    baseline: value,
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
    observed: {routes: ["demo://host/auth/query/probe"], feature_flags: {has_ssl_extension: true}},
  });
  const result = resolveIntent(map, {intent: "publish", requires: ["demo.publish"]});

  assert.equal(result.resolved, false);
  assert.equal(result.gap.kind, "route_unavailable");
  assert.equal(result.gap.detail, "demo://host/site/command/publish");
});

test("a refused twin fact blocks the command before it reaches a connector", () => {
  const map = composeMap({
    baseline: baseline(),
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
    observed: {
      feature_flags: {has_ssl_extension: true},
      capabilities: {
        "demo.publish": {state: "blocked", blockers: [{kind: "fact_refused", detail: "demo.docroot"}]},
      },
    },
  });
  const result = resolveIntent(map, {intent: "publish", requires: ["demo.publish"]});

  assert.equal(result.resolved, false);
  assert.equal(result.gap.execution_policy, EXECUTION_POLICY.PRECONDITION_BLOCKED);
  assert.equal(result.gap.kind, "fact_refused");
  assert.equal(result.gap.detail, "demo.docroot");
});

test("canonicalCapabilityEntry pins a fixed key set regardless of what the entry carries", () => {
  const entry = canonicalCapabilityEntry({
    id: "demo.a", effect: "query", transport: "rest", risk: "R0",
    execution_policy: "executable",
    twin_family: "demo", summary: "prose that must not reach identity",
    provided_by: [{connector: "c", uri: "demo://host/a/query/b"}],
  });

  assert.deepEqual(Object.keys(entry).sort(), [...CANONICAL_ENTRY_KEYS]);
  assert.equal("summary" in entry, false);
  assert.equal("twin_family" in entry, false);
});

test("canonicalCapabilityEntry sorts set-like fields so ordering cannot change identity", () => {
  const left = canonicalCapabilityEntry({
    id: "d", effect: "query", transport: "t", risk: "R0", execution_policy: "executable",
    requires_credentials: ["b", "a"], requires_feature_flags: ["y", "x"],
    blockers: [{kind: "credential_missing", detail: "b"}, {kind: "credential_missing", detail: "a"}],
    provided_by: [],
  });
  const right = canonicalCapabilityEntry({
    id: "d", effect: "query", transport: "t", risk: "R0", execution_policy: "executable",
    requires_credentials: ["a", "b"], requires_feature_flags: ["x", "y"],
    blockers: [{kind: "credential_missing", detail: "a"}, {kind: "credential_missing", detail: "b"}],
    provided_by: [],
  });

  assert.deepEqual(left, right);
});

test("map_hash ignores prose but tracks the decision surface", () => {
  const options = {
    observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ALL_CREDENTIALS,
    instanceId: "panel-1",
  };
  const reworded = baseline();
  reworded.capabilities[0].summary = "completely different wording";

  assert.equal(
    composeMap({...options, baseline: baseline()}).map_hash,
    composeMap({...options, baseline: reworded}).map_hash,
  );
  assert.notEqual(
    composeMap({...options, baseline: baseline()}).map_hash,
    composeMap({...options, baseline: baseline(), credentials: []}).map_hash,
  );
});

test("map_hash is independent of the observation timestamp", () => {
  const options = {baseline: baseline(), observed: {feature_flags: {has_ssl_extension: true}},
    credentials: ALL_CREDENTIALS, instanceId: "panel-1"};

  assert.equal(
    composeMap({...options, observedAt: "2026-01-01T00:00:00.000Z"}).map_hash,
    composeMap({...options, observedAt: "2026-07-29T00:00:00.000Z"}).map_hash,
  );
});
