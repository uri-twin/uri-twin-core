import {createHash} from "node:crypto";

export const TWIN_CAPABILITY_SCHEMA = "uri-twin.capability/v1";
export const TWIN_MAP_SCHEMA = "uri-twin.map/v1";

/**
 * Why this layer exists.
 *
 * A twin fact answers "what is" — the docroot is /X. It cannot answer the
 * question that actually stalls autonomy: "can this task be done here, and if
 * not, what exactly is missing?" Without that answer a connector fails, the
 * failure becomes a ticket, and a human is asked to rediscover a precondition
 * the system already knew about.
 *
 * A capability is the declared affordance: an effect reachable over a named
 * transport, requiring named credentials, provided by named connectors. The map
 * is baseline (git, reviewed) joined with observation (live API) and with the
 * credential handles actually held. Resolution then returns an executable plan
 * or a single named gap — never a bare failure.
 */

export const EXECUTION_POLICY = Object.freeze({
  EXECUTABLE: "executable",
  CREDENTIAL_MISSING: "credential-missing",
  DISCOVERY_ONLY: "discovery-only",
  ABSENT: "absent",
});

/** Baseline entry: reviewed, versioned, shipped in git. Never holds a secret. */
export function defineCapability({
  id,
  twinFamily,
  effect,
  transport,
  risk = "R1",
  requiresCredentials = [],
  providedBy = [],
  requiresCapabilities = [],
  requiresFeatureFlags = [],
  summary = "",
}) {
  if (!/^[a-z][a-z0-9.-]{1,95}$/.test(String(id || ""))) throw new Error("capability_id_invalid");
  if (!["query", "command"].includes(effect)) throw new Error("capability_effect_invalid");
  if (!providedBy.length) throw new Error("capability_provider_required");
  return {
    id: String(id),
    twin_family: String(twinFamily),
    effect,
    transport: String(transport),
    risk: String(risk),
    requires_credentials: requiresCredentials.map(String),
    requires_capabilities: requiresCapabilities.map(String),
    requires_feature_flags: requiresFeatureFlags.map(String),
    provided_by: providedBy.map((entry) => ({
      connector: String(entry.connector),
      uri: String(entry.uri),
      preconditions: (entry.preconditions || []).map(String),
    })),
    summary: String(summary),
  };
}

/**
 * Absence must be observed, not inferred. An unobserved capability is assumed
 * present so that feature flags remain the single place where "this panel does
 * not have it" is decided; inferring absence here too produced two blockers for
 * one cause.
 */
function presence(capability, observed) {
  const state = observed?.capabilities?.[capability.id];
  if (state === undefined) return "present";
  if (state === false) return "absent";
  if (state === "discovery-only") return "discovery-only";
  return "present";
}

function missingFlags(capability, observed) {
  const flags = observed?.feature_flags || {};
  return capability.requires_feature_flags.filter((flag) => flags[flag] !== true);
}

function missingCredentials(capability, held) {
  const handles = new Set(held || []);
  return capability.requires_credentials.filter((name) => !handles.has(name));
}

/**
 * Join baseline with observation and held credentials.
 *
 * Order matters: absence beats credentials. Reporting "no credential" for an
 * extension that is not installed would send someone hunting for a token that
 * would change nothing.
 */
export function composeMap({baseline, observed = {}, credentials = [], instanceId, observedAt = new Date().toISOString()}) {
  if (!baseline?.capabilities?.length) throw new Error("map_baseline_required");
  const entries = baseline.capabilities.map((capability) => {
    const flags = missingFlags(capability, observed);
    const state = presence(capability, observed);
    const credentialGaps = missingCredentials(capability, credentials);

    let policy = EXECUTION_POLICY.EXECUTABLE;
    const blockers = [];
    if (state === "absent" || flags.length) {
      policy = EXECUTION_POLICY.ABSENT;
      if (state === "absent") blockers.push({kind: "not_installed", detail: capability.id});
      for (const flag of flags) blockers.push({kind: "feature_flag_off", detail: flag});
    } else if (state === "discovery-only") {
      policy = EXECUTION_POLICY.DISCOVERY_ONLY;
      blockers.push({kind: "no_reviewed_profile", detail: capability.id});
    } else if (credentialGaps.length) {
      policy = EXECUTION_POLICY.CREDENTIAL_MISSING;
      for (const handle of credentialGaps) blockers.push({kind: "credential_missing", detail: handle});
    }

    return {...capability, execution_policy: policy, blockers};
  });

  const index = new Map(entries.map((entry) => [entry.id, entry]));
  // A capability is only as executable as the capabilities it stands on.
  for (const entry of entries) {
    if (entry.execution_policy !== EXECUTION_POLICY.EXECUTABLE) continue;
    for (const dependency of entry.requires_capabilities) {
      const target = index.get(dependency);
      if (!target || target.execution_policy !== EXECUTION_POLICY.EXECUTABLE) {
        entry.execution_policy = target ? target.execution_policy : EXECUTION_POLICY.ABSENT;
        entry.blockers = [...entry.blockers, {kind: "dependency_unmet", detail: dependency}];
      }
    }
  }

  const body = entries.map((entry) => ({...entry}));
  return {
    schema: TWIN_MAP_SCHEMA,
    twin_family: String(baseline.twin_family),
    baseline_version: String(baseline.version),
    instance_id: String(instanceId),
    observed_at: String(observedAt),
    map_hash: `sha256:${createHash("sha256").update(JSON.stringify(body)).digest("hex")}`,
    capabilities: body,
  };
}

/**
 * Resolve an intent into an ordered plan or a single actionable gap.
 *
 * The gap is deliberately one item, not a list: an operator handed five
 * simultaneous blockers reopens the same triage the twin is meant to end.
 * Dependencies come first, so the reported gap is the deepest unmet one.
 */
export function resolveIntent(map, {intent, requires = []}) {
  const index = new Map(map.capabilities.map((entry) => [entry.id, entry]));
  const plan = [];
  const seen = new Set();

  const visit = (id, trail) => {
    if (seen.has(id)) return null;
    if (trail.includes(id)) throw new Error(`capability_cycle:${id}`);
    const entry = index.get(id);
    if (!entry) return {kind: "capability_unknown", detail: id, capability: id};

    for (const dependency of entry.requires_capabilities) {
      const gap = visit(dependency, [...trail, id]);
      if (gap) return gap;
    }
    if (entry.execution_policy !== EXECUTION_POLICY.EXECUTABLE) {
      const blocker = entry.blockers[0] || {kind: "not_executable", detail: id};
      return {...blocker, capability: id, execution_policy: entry.execution_policy};
    }
    seen.add(id);
    plan.push({
      capability: entry.id,
      effect: entry.effect,
      connector: entry.provided_by[0].connector,
      uri: entry.provided_by[0].uri,
      transport: entry.transport,
      risk: entry.risk,
    });
    return null;
  };

  for (const id of requires) {
    const gap = visit(id, []);
    if (gap) return {schema: TWIN_MAP_SCHEMA, intent, resolved: false, gap, plan: []};
  }
  return {schema: TWIN_MAP_SCHEMA, intent, resolved: true, gap: null, plan};
}
