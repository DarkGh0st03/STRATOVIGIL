# Module `benchmark`

**Contents (M7b):** `baseline.ts`, the baseline of isolated steps (`isolatedSteps`, `claimOf`, `needsMore`): each request of a declared path as a question of its own on the initial snapshot. The command is `src/application/benchmark/baseline.ts`. See `docs/phase-08/m7b/ISOLATED_STEP_BASELINE.md`. `relevance.ts` (`relevantEvidence`: the classes of evidence a path may need), `needed-evidence.ts` (`neededEvidence`: the observations that its principals, its resources and its network need and nobody made) and `evidence-gate.ts` (`observedEvidence`, `decideEvidence`: whether a scenario can be evaluated on what was found). See `docs/phase-08/m7b/EVIDENCE_RELEVANCE.md`. `plan.ts` (the order of a run) and `run-gate.ts` (whether a run can be used: its journal against the plan, every step against its confinement record). See `docs/phase-08/m7b/BENCHMARK_RUN.md`. `declared-identity.ts` names a source identity that a scenario declares and no session can have. A comparison with other tools is not here.

**Responsibility:** Benchmark orchestration: gate (run validity, evidence profiles, MC7 relevance), bench (B0/B1/SV runs). Has no access to labels and cannot import scoring (MC8b).

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
