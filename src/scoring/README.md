# Module `scoring`

**Status (M7b, first part):** `metrics.ts`, pure functions: `joinLabels` (labels and scenarios one to one, or a refusal) and `metricsOf` (matrices, rates with their denominators, disagreement between the arms). No command uses them yet, and nothing reads a label file. See `docs/phase-08/m7b/BENCHMARK_METRICS.md`.

**Responsibility:** The only module allowed to read frozen labels: consumes a sealed RunManifest digest and LabelSet digest (MC8b, S2). Importable only by application.

**Planned in:** M7b, M8.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
