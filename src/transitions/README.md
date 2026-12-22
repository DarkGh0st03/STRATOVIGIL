# Module `transitions`

**Status (M2b):** seed implemented: versioned transition catalog (`catalog.ts`, six FR37 families, AssumeRole request context only, no effects), AC/DC policy-source registry (`registry.ts`: exact supported actions, IAM group class, action-specific limitations, M2b-R1/R4), condition-key applicability rules (`condition-keys.ts`, M2b-R2), attacker-choice rules in the catalog (M2b-R3) and cited AWS sources (`sources.ts`).

**Operation catalog (M4a, `operations.ts`, version 0.1.0):** twelve IAM operations with their documented effect on one M1 policy slot (inline policies, managed attachments, permissions boundaries, for roles and users), parameter domains, cited pages and undischarged preconditions; other operations unsupported with a reason. Data only: it describes effects, it decides nothing.

**Responsibility:** Versioned transition catalog and policy-source registry data (AC/DC classes, combination rules) plus per-family effect functions. Shared with the verifier (declared TCB).

**Planned in:** M2b, M4.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
