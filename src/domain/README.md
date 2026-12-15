# Module `domain`

**Status (M1a):** implemented: strict Zod schemas (zod 4.6.7) for the fixture bundle, SourceObservation, EvidenceAssertion, PolicySlot, ListingCoverage, CoverageEntry, Snapshot, SnapshotManifest, GraphModel, CandidatePath, RunManifest and IngestConfig; input bounds (`input-bounds.ts`). M2b adds the versioned evaluation contracts (`evaluation.ts`, contract 0.1.0): request specification, request facts, request context with D/A/V/U classification and justification, policy entries and source coverage, resolved request, evaluator call, evaluator observation (raw decision, attributions, validation issues, operational errors), obligation records and the evidence-aware request conclusion with provenance. PathState, PathResult and VerificationRecord come in later milestones. See `docs/phase-08/m1/INFORMATION_MODEL.md`.

**Responsibility:** Typed information model of architecture 5.2: SourceObservation, EvidenceAssertion, PolicySlot/CoverageEntry, SnapshotManifest, CandidatePath, PathState, EvaluationRecord, PathResult, RunManifest, VerificationRecord. Pure types and schemas, no I/O.

**Planned in:** M1 onward.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.

**IAM group evidence extension (v0.2):** `group-evidence.ts` defines the versioned group evidence bundle, configuration, normalised `GroupEvidence` artefact and `AccessReviewSummary` (schemas `stratovigil.group-evidence-bundle/v0.1`, `stratovigil.group-evidence-config/v0.1`, `stratovigil.group-evidence/v0.2`, `stratovigil.access-review-summary/v0.2`; the output schemas were raised from v0.1 by the corrections IAM-G-R1 and IAM-G-R2). The M1 schemas are unchanged. See `docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md`.

**M4a state foundation (contract 0.1.1):** `evidence-state.ts` defines the generic evidence-state contracts (schemas `stratovigil.evidence-state/v0.1`, `stratovigil.evidence-state-seed/v0.1`, `stratovigil.evidence-state-update/v0.1`): abstract keys, observed records with provenance and original evidence references, hypothetical review annotations, scope, derived conflicts and digests, issues, read views and bounds (`EVIDENCE_STATE_LIMITS`). Strings and numbers are restricted to what the foundation canonicalizes and decodes (M4A-S-R1). No authorization or IAM semantics. See `docs/phase-08/m4a/EVIDENCE_STATE_MODEL.md`.

**M4a state overlays (contract 0.1.0):** `state-overlay.ts` defines the generic overlay contracts (schemas `stratovigil.state-overlay/v0.1`, `stratovigil.state-overlay-seed/v0.1`, `stratovigil.state-write-set/v0.1`): slots with declared singleton or multi classes, bindings to evidence-state keys, listing declarations with observed basis, hypothetical write sets, slot and listing views, issues and bounds (`STATE_OVERLAY_LIMITS`). No authorization or IAM semantics. See `docs/phase-08/m4a/STATE_OVERLAY_MODEL.md`.
