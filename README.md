# @uri-twin/core

Portable contracts for URI-addressable digital twins and autonomous connector planning.

The core separates three things that are easy to conflate:

1. a reviewed baseline in Git describes environments, services, resource types,
   workflows, connector routes and credential **handles**;
2. API observations enrich one instance with current resources, routes, feature
   flags and bindings, but cannot grant a capability absent from the baseline;
3. the resolver returns an ordered multi-connector plan or one actionable gap.

Authority, secret values and command execution remain outside the twin. A twin
can describe a `command` capability so the resolver can point to it, but twin
routes and emitted facts are always `query` operations.

## Packages

- `src/index.mjs` — `subactor.twin-fact/v1`, stable payload hash and secret-key guard;
- `src/capability.mjs` — capability definition, API enrichment, provider selection,
  deterministic `uri-twin.map/v1` hash and dependency resolver;
- `schemas/twin-fact.v1.json` — portable fact-envelope schema.

Provider selection can require loaded connector/route inventory, named
credential handles, feature flags and environment bindings. Alternative
providers let one workflow use different APIs without leaking their credentials
into the map.

```bash
npm install
npm test
```

## Security boundary

- no secret values in facts, observations, Git URLs or plans;
- raw `http://`, `https://` and `file://` are not twin fact URIs;
- unknown API resources remain `review-required` discoveries;
- `planned` capabilities remain non-executable even if a credential appears;
- a changed description does not alter `map_hash`, while a changed decision
  surface does.

The reference consumer is `urirun-connector-subactor-twin-map`. It loads a
platform baseline from Git, records the exact commit and digest, and retains a
validated last-known-good availability fallback.
