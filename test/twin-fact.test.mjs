import assert from "node:assert/strict";
import test from "node:test";
import {assertQueryUri, buildTwinFact} from "../src/index.mjs";

test("query URI accepted; command URI rejected", () => {
  assert.doesNotThrow(() => assertQueryUri("plesk://host/site/query/docroot"));
  assert.doesNotThrow(() => assertQueryUri("github://host/repo/query/list"));
  assert.throws(() => assertQueryUri("plesk://host/site/command/sync"), /command/);
  assert.throws(() => assertQueryUri("https://example/docroot"), /scheme/);
});

test("buildTwinFact hashes payload and rejects secret keys", () => {
  const fact = buildTwinFact({
    twinType: "plesk.site.docroot",
    instanceId: "panel-demo",
    uri: "plesk://host/site/query/docroot",
    payload: {domain: "docs.subactor.com", docroot: "/docs.subactor.com"},
  });
  assert.equal(fact.schema, "subactor.twin-fact/v1");
  assert.match(fact.snapshot_hash, /^sha256:[a-f0-9]{64}$/);
  assert.throws(
    () => buildTwinFact({
      twinType: "plesk.site.docroot",
      instanceId: "panel-demo",
      uri: "plesk://host/site/query/docroot",
      payload: {api_token: "nope"},
    }),
    /secret_key/,
  );
});
