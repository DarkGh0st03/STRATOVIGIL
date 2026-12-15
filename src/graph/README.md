# Module `graph`

**Status (M1c):** implemented: structural typed directed multigraph (`build.ts`) and CandidatePath structural validation (`candidates.ts`: INPUT_ERROR or UNKNOWN only; no discovery, evaluation, composition or verification).

**Responsibility:** Structural typed multigraph derived from the normalised snapshot. Never an authorisation oracle; no effective-access edges (architecture 5.2).

**Planned in:** M1.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
