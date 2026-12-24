# Module `ports`

**Contents:** `ArtifactStore` (content-addressed, create-only, verified reads, manifest published last), `InputReader` (confined, bounded) and `Evaluator` (M2b: takes a validated `EvaluatorCall`, returns an `EvaluatorRun` observation, never throws for evaluator or operational failures, `dispose()` releases the worker). `container-runtime.ts` is the port to the container engine of the confined profile (M6).

**Responsibility:** Typed interfaces the core depends on (ArtifactStore, InputReader, Evaluator, container runtime). Implemented by adapters. The verifier is NOT a port (architecture 5.1 revision).

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
