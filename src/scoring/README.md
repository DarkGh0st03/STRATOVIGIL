# Module `scoring`

**Status (M0):** placeholder (no code).

**Responsibility:** The only module allowed to read frozen labels: consumes a sealed RunManifest digest and LabelSet digest (MC8b, S2). Importable only by application.

**Planned in:** M7b, M8.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
