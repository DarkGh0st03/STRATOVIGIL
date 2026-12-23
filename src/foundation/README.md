# Module `foundation`

**Status (M1a):** implemented: schema identifiers and envelope check (M0); bounded byte-level JSON decoder with duplicate-key detection (`bounded-json.ts`, P6); RFC 8785 canonicalisation (`jcs.ts`); JSON text with visible characters only (`visible-json.ts`); SHA-256 digests (`digest.ts`); lexical relative-path confinement (`relative-path.ts`).

**Responsibility:** Dependency-free primitives shared by every module: schema identifiers and versioning rules; later canonical JSON (JCS), hashing and bounded parsing primitives (shared TCB, threat model S3).

**Planned in:** M0 (versioning); M1 (canonicalisation, hashing, bounded parsing).

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
