# Module `verification`

**Status (M3):** seed verifier implemented for the single-step AssumeRole vertical slice. Built test-first: the tests and the activated `malformed-structure` corpus were committed first, against a stub that returned INCONCLUSIVE (22 failing tests by design); the implementation followed.

**Responsibility:** Independent verifier (MC4). It re-derives everything it checks from artefacts: it reads the M1 snapshot itself (`evidence-view.ts`), rebuilds the initial state, the policy set, the request context and its own evaluator call (`reconstruct.ts`), replays the evaluation, and checks certificates, bindings and the transition (`path-verifier.ts`). Structural trust boundary (`structure.ts`): bytes must match their reference, decode within bounds, satisfy the strict contract and be canonical. It never imports validation, the context builder, the conclusion rules, the classifier, the proof builder or the graph builder (enforced by `npm run check:boundaries` and by an import-independence test).

**Statuses:** VERIFIED, FAILED (any check failed), INCONCLUSIVE (a condition could not be established, or a mandatory check of the certificate kind is missing). PENDING is the application-level state of a result without a bound VerificationRecord.

**M3 review corrections (M3-R1..R4):**
- `candidate.ts` (R1): the verifier reads the candidate records of the verified ingest run and the candidate object itself, and establishes membership, identity, structure and that the specification instantiates exactly that candidate (foothold, actor, family, target, fixed parameters, goal, singleton domain, no free choice). It does not reuse the engine's binding.
- `consistency.ts` (R2): the stored validate configuration is read and checked against the bound specification, the ingest binding, the result's versions and the supported limits; the result and certificate must state the singleton scope with the registry limitations of `sts:AssumeRole`; counters must match the reconstructed proof; VERIFIED requires every mandatory check of the certificate kind (`completeness`).
- `refutation:basis` (R3): an implicit refutation needs the replay to attribute the implicit denial to the trust policy, which the verifier's own policy set contains and whose grant the registry requires; otherwise INCONCLUSIVE.
- Build identity (R4, `application/build-info.ts`): digest of the compiled import closure of `verify`, `inspect` and the evaluator worker.

**M3 final corrections (verifier 0.1.1):** `VERIFIER_VERSION` is `0.1.1` and is part of the build identity, so a record of verifier 0.1.0 is not reused (PENDING). `refutation:basis` is INCONCLUSIVE when the replay reports any qualified implicit denial (for example `identity:no-policy`). `inspect` uses a record only if its status follows from its checks (`statusOf` with the mandatory checks of the certificate kind).

**Reasoning independence vs shared TCB:** the verifier shares no reasoning code with the engine (resolver, context builder, conclusion rules, candidate binding, certificate builder), but it does share trusted code: the domain contracts, foundation (canonicalisation, digests), the transitions catalog, AssumeRole model and policy-source registry, and the evaluator adapter. A defect there affects both and is not caught by verification; it is bound by the build identity instead.

**Seed scope (M3):** single AssumeRole step with a fixed concrete request; identity policies inline only (managed attachments: not established); permissions boundary known-absent only; SCP/RCP via the organisation path; supported context keys only; witness, robust-explicit-deny and required-resource-grant-absent certificates. `complete-filter` and `complete-grant-sources` refutations, and anything else outside the seed, are INCONCLUSIVE, never VERIFIED. See `docs/phase-08/m3/VERIFIER_SUPPORT_MATRIX.md`.

**History records (M4a, `history-verifier.ts`, version 0.1.0):** `verifyTransitionHistoryRecord` reconstructs the conclusion of the engine about a supplied transition history without importing engine code: it walks the steps, reads every operation claim against the catalog, establishes targets and principals, follows the overlay chain and the constraints of sessions, and compares field by field with the record. It shares the domain contracts, foundation, the operation catalog and the abstract transition checker as trusted code. VERIFIED, FAILED, INCONCLUSIVE as above. See `docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md`.

**Condition region proofs (M4c, `region-verifier.ts`, version 0.1.0):** `verifyConditionRegions` checks a proof that the possible states of every condition key are split into regions on which each condition has one truth value. It reads the policies itself (`condition-reading.ts`) and computes the truth vectors some possible state has by another construction than the engine (`condition-truth.ts`: derivatives of patterns, ordered boundaries, union closure of sets of values). It shares with the engine only the domain contracts, foundation and the readings declared in the semantic profile. See `docs/phase-08/m4c/INDEPENDENT_PARTITION_MODEL.md`.

**Request classifications (M4c, `request-verifier.ts`, version 0.1.0):** `verifyRequestClassification` rebuilds the policy set, key states, regions and the decision of every cell. It decides every condition itself and gives the evaluator only the statements that apply, without conditions. Fragment: `sts:AssumeRole` asked by a role or a role session; everything else is INCONCLUSIVE. See `docs/phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md`.

**History classifications (M4c, `history-classification-verifier.ts`, version 0.1.0):** `verifyHistoryClassification` walks a verified history again, rebuilds the state of every position by itself (`position-state.ts`), verifies every request classification on it and derives what they give together. See `docs/phase-08/m4c/HISTORY_CLASSIFICATION_MODEL.md`.

**Path bindings (M4d, `path-binding-verifier.ts`, version 0.1.0):** `verifyPathBinding` describes the one path of a verified history and its requests, compares the declared candidate with it, and gives a bound path the outcome of the whole history. See `docs/phase-08/m4d/PATH_BINDING_MODEL.md`.

**Planned growth:** M4c, M5.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
