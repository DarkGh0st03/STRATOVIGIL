# Module `benchmark`

**Status (M7b, first part):** `baseline.ts`, the baseline of isolated steps (`isolatedSteps`, `claimOf`, `needsMore`): each request of a declared path as a question of its own on the initial snapshot. The command is `src/application/benchmark/baseline.ts`. See `docs/phase-08/m7b/ISOLATED_STEP_BASELINE.md`. `relevance.ts` (`relevantEvidence`: the classes of evidence a path may need) and `evidence-gate.ts` (`observedEvidence`, `decideEvidence`: whether a scenario can be evaluated on what was found). See `docs/phase-08/m7b/EVIDENCE_RELEVANCE.md`. The checks of a whole run and the runs of several methods are not implemented.

**Responsibility:** Benchmark orchestration: gate (run validity, evidence profiles, MC7 relevance), bench (B0/B1/SV runs). Has no access to labels and cannot import scoring (MC8b).

**Planned in:** M7b, M7c.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
