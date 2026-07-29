import {createHash} from "node:crypto";

export const TWIN_FACT_SCHEMA = "subactor.twin-fact/v1";

const SECRETISH = /(password|secret|token|api[_-]?key|authorization)/i;

/**
 * Build a twin fact envelope. Does not talk to any panel.
 * @param {object} args
 */
export function buildTwinFact({
  twinType,
  instanceId,
  uri,
  payload,
  observedAt = new Date().toISOString(),
  freshnessMs = 0,
  featureFlags = {},
  redacted = [],
}) {
  assertQueryUri(uri);
  assertNoSecrets(payload);
  const body = stable(payload);
  const snapshotHash = `sha256:${createHash("sha256").update(JSON.stringify(body)).digest("hex")}`;
  return {
    schema: TWIN_FACT_SCHEMA,
    twin_type: String(twinType),
    instance_id: String(instanceId),
    uri: String(uri),
    observed_at: String(observedAt),
    freshness_ms: Number(freshnessMs) || 0,
    snapshot_hash: snapshotHash,
    feature_flags: featureFlags && typeof featureFlags === "object" ? featureFlags : {},
    payload: body,
    redacted: Array.isArray(redacted) ? redacted.map(String) : [],
  };
}

export function assertQueryUri(uri) {
  const value = String(uri || "");
  const scheme = value.match(/^([a-z][a-z0-9+.-]*):\/\//)?.[1];
  if (!scheme || ["http", "https", "file"].includes(scheme)) {
    throw new Error("twin_uri_scheme_invalid");
  }
  if (/\/command\//.test(value)) {
    throw new Error("twin_uri_command_forbidden");
  }
  if (!/\/query\//.test(value)) {
    throw new Error("twin_uri_must_be_query");
  }
}

function assertNoSecrets(value, path = "$") {
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertNoSecrets(item, `${path}[${index}]`));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      if (SECRETISH.test(key)) throw new Error(`twin_fact_secret_key_forbidden:${path}.${key}`);
      assertNoSecrets(child, `${path}.${key}`);
    }
  }
}

function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, stable(value[key])]));
  }
  return value;
}
