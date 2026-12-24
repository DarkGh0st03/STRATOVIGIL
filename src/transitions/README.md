# Module `transitions`

**Contents:** versioned transition catalog (`catalog.ts`, six FR37 families, request contexts for AssumeRole and for changes of the policies or the boundary of a role or a user, for passing a role and for each resource of a launch, and what a step of each family changes in a history), AC/DC policy-source registry (`registry.ts`: exact supported actions, IAM group class, action-specific limitations), condition-key applicability rules (`condition-keys.ts`), attacker-choice rules in the catalog and cited AWS sources (`sources.ts`).

**Operation catalog (M4a, `operations.ts`, version 0.1.0):** twelve IAM operations with their documented effect on one M1 policy slot (inline policies, managed attachments, permissions boundaries, for roles and users), parameter domains, cited pages and undischarged preconditions; other operations unsupported with a reason. Data only: it describes effects, it decides nothing.

**Responsibility:** Versioned transition catalog and policy-source registry data (AC/DC classes, combination rules) plus per-family effect functions. Shared with the verifier (declared TCB).

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.
