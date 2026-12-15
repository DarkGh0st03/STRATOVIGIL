# Module `ports`

**Status (M2b):** implemented: `ArtifactStore` (content-addressed, create-only, verified reads, manifest published last), `InputReader` (confined, bounded) and `Evaluator` (M2b: takes a validated `EvaluatorCall`, returns an `EvaluatorRun` observation, never throws for evaluator or operational failures, `dispose()` releases the worker). The CandidateSource port comes later.

**Responsibility:** Typed interfaces the core depends on (EvidenceReader, Evaluator, ArtifactStore, CandidateSource). Implemented by adapters. The verifier is NOT a port (architecture 5.1 revision).

**Planned in:** M1, M2b.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
