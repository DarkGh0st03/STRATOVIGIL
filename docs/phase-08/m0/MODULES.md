# M0 module layout and import boundaries

Source of truth: `tools/architecture/module-rules.mjs`. Enforcement:
`npm run check:boundaries` (CLI) and `test/architecture/boundaries.test.ts`
(the same checker under Vitest, plus rule-level tests). Changing a rule is an
architecture change and needs review.

## Modules

Each directory under `src/` is one module with a `README.md` stating its M0
status. Only `foundation` and `application` contain code in M0; every other
module is an explicit placeholder with no code, so no semantics are faked.

| Module | May import | I/O built-ins / granted packages (M0-R2) | Purpose |
| --- | --- | --- | --- |
| foundation | (nothing) | no / none | Dependency-free primitives: schema identifiers, versioned envelopes; later JCS, hashing, bounded parsing |
| domain | foundation | no / `zod` | Pure information model and schemas |
| ports | foundation, domain | no / none | Interfaces the core depends on |
| evidence | foundation, domain, ports | no / none | Provenance, coverage, freshness, snapshot |
| graph | foundation, domain, evidence | no / none | Structural graph; not an oracle |
| transitions | foundation, domain | no / none | Catalogue, registry data, effect functions (shared with the verifier as declared TCB) |
| validation | foundation, domain, ports, evidence, graph, transitions | no / none | Semantic engine: context, resolver, partitions, composer, classifier, proofs |
| verification | foundation, domain, ports, evidence, transitions | no / none | Independent verifier; never imports validation or graph (MC4) |
| reporting | foundation, domain | no / none | Rendering only; never recomputes labels (MC8a) |
| benchmark | foundation, domain, ports, evidence, graph, transitions, validation | no / none | gate and bench; no label access (MC8b) |
| scoring | foundation, domain | no / none | Only module that reads labels; imported only by application (MC8b) |
| adapters | foundation, domain, ports | yes / `@actsecurity/iam-simulate` | Implementations of ports: filesystem, evaluator worker, Prowler readers |
| application | all modules | yes / none | Composition root and CLI |

The approved separations encoded by these rules:

- the verifier cannot depend on the engine (`validation`) or the graph, and
  so cannot reuse the engine's context builder, resolver, partition builder,
  composer or classifier (MC4, threat model S3, roadmap R4);
- only `application` imports `scoring`, so neither `benchmark` nor
  `reporting` can read labels (MC8b);
- `reporting` cannot import `validation`, so it cannot recompute labels (MC8a);
- core modules (all except `adapters` and `application`) have no I/O rights.

## Third-party package grants (M0-R2)

A module may import a third-party package only when all three hold:

1. the package is in that module's own `packages` list in `module-rules.mjs`;
2. the package is in `APPROVED_PACKAGES` (same file), with the decision that
   approved it and its expected licence;
3. the package is a runtime dependency in `package.json`.

Current grants, of which **none is installed in M0**:

- `zod` (approved stack, input validation; MIT) for `domain` only. The
  other modules use the schemas through `domain`, so the verifier shares
  them as part of its declared TCB without importing Zod itself.
- `@actsecurity/iam-simulate` (AGPL-3.0-or-later) for `adapters`
  only, behind the Evaluator port. The name was corrected at the M2a identity
  gate; M0 had used the frozen former name `@cloud-copilot/iam-simulate`.
  M2a installs it as a devDependency for the test-only conformance harness,
  so an import from `src/` is still rejected by rule 3 until a later
  milestone adds the production adapter. The verifier, the engine and the
  composition root cannot import it directly. Its licence is covered by the
  approved exception described in `SUPPLY_CHAIN.md`. A test requires the
  modules allowed by the licence exception to match the modules granted here.

The test `grants third-party packages narrowly` pins the complete grant table,
so any new grant shows up as a test change in review. Subpath, type-only and
dynamic imports are checked like ordinary imports.

## What the checker enforces

For every `.ts` file under `src/` it parses the source with the TypeScript
compiler API and inspects every module reference: `import` and
`export … from` (including type-only forms), `import x = require()`, dynamic
`import()`, `require()` calls and `import("…")` type references. It reports:

- an import of a module not in the importing module's `allows` list;
- a non-literal specifier (cannot be checked, so it is forbidden);
- absolute paths, paths that escape `src/`, files outside any module and
  undeclared module directories;
- a Node built-in other than the pure allowlist (`assert`, `buffer`, `crypto`,
  `events`, `string_decoder`, `url`, `util`) in a core module, and `vm`
  everywhere;
- a third-party package that is not granted to the importing module, not in
  `APPROVED_PACKAGES`, or not a runtime dependency in `package.json`;
- symbolic links in the source tree.

Defence in depth: ESLint forbids the ambient globals `process`, `fetch`,
`XMLHttpRequest`, `WebSocket` and `require` in core modules, and `eval` /
`new Function` everywhere.

## Limits

The checker is static. It does not stop code that obtains capabilities
reflectively at run time (for example through `globalThis`), and it does not
review what a permitted module does. Process-level confinement is the job of
the execution profile (M6, ST05). The rules cover `src/` only; `test/` and
`tools/` are not product code.

## Versioned schemas and configuration

`src/foundation/schema-id.ts` defines schema identifiers of the form
`stratovigil.<kind>/v<major>.<minor>` and the compatibility rule: same kind and
major; for major 0 (unstable) the minor must match exactly; for major 1 and
above an artefact is readable when its minor is not newer than the reader's.
`src/foundation/envelope.ts` checks the `schema` header of a parsed JSON
document as an own data property of a plain object, so a header inherited
through the prototype or provided by an accessor is rejected. M0 uses it for
`traceability/rtm.json` (`stratovigil.public-traceability/v0.1`), the mutation corpus
manifest (`stratovigil.mutation-corpus/v0.1`) and the licence report
(`stratovigil.licence-report/v0.1`). Domain schemas arrive with M1.
