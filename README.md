# @uri-twin/core

Observe-only fact envelope for URI twins.

- Schema: `schemas/twin-fact.v1.json` (`subactor.twin-fact/v1`)
- Helpers: `buildTwinFact`, `assertQueryUri` (query only; no `/command/`)

```bash
npm test
```

Does not call Plesk, DNS providers, or Subactor Control.
