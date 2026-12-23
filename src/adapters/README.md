# Module `adapters`

**Status (M2b):** implemented: filesystem `FsArtifactStore` and `FsInputReader` (`fs-common.ts`: confinement, bounded reads, bounded Windows retry) and `fs-report-writer.ts` (one new file for the operator, never over another one and never in the workspace); a store over others that are only read (`openLayered`) and `fs-operation-log.ts` (M6); production IAM evaluator adapter `iam-evaluator/` (M2b): `WorkerEvaluator` (Evaluator port; bounded `worker_threads` worker with `resourceLimits`, deadlines, input and output bounds, termination, restart and validated replies), `policy-grammar.ts` (P5 class-specific validation: invalid, valid but unsupported, supported; the comparisons the pinned evaluator decides otherwise than IAM are unsupported, see [EVALUATOR_CONDITION_LIMITS.md](../../docs/phase-08/m2b/EVALUATOR_CONDITION_LIMITS.md)), `simulation.ts` (Strict mapping to `@actsecurity/iam-simulate` 0.1.214 and back; no name-based RCP mapping) and the worker entry `worker.ts`. The worker is a resource boundary, not a sandbox: synthetic inputs only. Prowler readers (M7c) are not implemented.

**Responsibility:** Infrastructure adapters implementing ports: file-system artefact store, iam-simulate evaluator adapter (worker_threads with resourceLimits), Prowler output readers. Only adapters and application may use I/O built-ins.

**Planned in:** M1, M2a/M2b, M7c.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
