# Module `scoring`

**Status (M7b):** pure functions. `metrics.ts`: `joinLabels` (labels and scenarios one to one, or a refusal) and `metricsOf` (matrices, rates with their denominators, disagreement between the arms). `anchor.ts`: `verifyAnchor` (the two ledger entries and their commits, from raw git objects). `score.ts`: `scoreOf` (the report, or a refusal without a number). See `docs/phase-08/m7b/BENCHMARK_METRICS.md`, `BENCHMARK_ANCHOR.md` and `BENCHMARK_SCORE.md`.

**Responsibility:** The only module allowed to read frozen labels: consumes a sealed RunManifest digest and LabelSet digest (MC8b, S2). Importable only by application.

**Planned in:** M7b, M8.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
