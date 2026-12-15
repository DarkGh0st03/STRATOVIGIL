// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Single source of truth for module dependency boundaries (architecture 5.1–5.4,
 * MC4, MC8b, threat model S3). Every directory directly under src/ must be a
 * declared module. A module may import itself and the modules listed in
 * `allows`; everything else is a violation. A module may import a third-party
 * package only if the package is listed in its own `packages` allowlist, is in
 * APPROVED_PACKAGES, and is a runtime dependency in package.json. Changing this
 * table is an architectural change and requires review.
 */

/**
 * @typedef {object} ModuleRule
 * @property {readonly string[]} allows  Other src/ modules this module may import.
 * @property {boolean} io                May import I/O-capable Node built-ins (fs, net, child_process, ...).
 * @property {readonly string[]} packages  Exact third-party package names this module may import (M0-R2).
 * @property {string} purpose            One-line rationale.
 */

/** @type {Readonly<Record<string, ModuleRule>>} */
export const MODULE_RULES = Object.freeze({
  foundation: {
    allows: [],
    io: false,
    packages: [],
    purpose: 'Dependency-free primitives (versioning; later JCS, hashing, bounded parsing).',
  },
  domain: {
    allows: ['foundation'],
    io: false,
    packages: ['zod'],
    purpose: 'Pure information model and schemas.',
  },
  ports: {
    allows: ['foundation', 'domain'],
    io: false,
    packages: [],
    purpose: 'Interfaces the core depends on.',
  },
  evidence: {
    allows: ['foundation', 'domain', 'ports'],
    io: false,
    packages: [],
    purpose: 'Provenance, coverage, freshness, snapshot (certified-result TCB).',
  },
  graph: {
    allows: ['foundation', 'domain', 'evidence'],
    io: false,
    packages: [],
    purpose: 'Structural graph derived from the snapshot; not an oracle.',
  },
  transitions: {
    allows: ['foundation', 'domain'],
    io: false,
    packages: [],
    purpose: 'Catalog, registry data, effect functions (shared with verifier).',
  },
  validation: {
    allows: ['foundation', 'domain', 'ports', 'evidence', 'graph', 'transitions'],
    io: false,
    packages: [],
    purpose: 'Semantic engine: context, resolver, partitions, composer, classifier, proofs.',
  },
  verification: {
    allows: ['foundation', 'domain', 'ports', 'evidence', 'transitions'],
    io: false,
    packages: [],
    purpose: 'Independent verifier: never imports validation or graph (MC4).',
  },
  reporting: {
    allows: ['foundation', 'domain'],
    io: false,
    packages: [],
    purpose: 'Rendering only; never recomputes labels (MC8a).',
  },
  benchmark: {
    allows: ['foundation', 'domain', 'ports', 'evidence', 'graph', 'transitions', 'validation'],
    io: false,
    packages: [],
    purpose: 'gate and bench; no label access, never imports scoring (MC8b).',
  },
  scoring: {
    allows: ['foundation', 'domain'],
    io: false,
    packages: [],
    purpose: 'Only module allowed to read labels; importable only by application.',
  },
  adapters: {
    allows: ['foundation', 'domain', 'ports'],
    io: true,
    packages: ['@actsecurity/iam-simulate'],
    purpose: 'Implementations of ports; filesystem, evaluator worker, Prowler readers.',
  },
  application: {
    allows: [
      'foundation',
      'domain',
      'ports',
      'evidence',
      'graph',
      'transitions',
      'validation',
      'verification',
      'reporting',
      'benchmark',
      'scoring',
      'adapters',
    ],
    io: true,
    packages: [],
    purpose: 'Composition root and CLI.',
  },
});

/**
 * @typedef {object} ApprovedPackage
 * @property {string} decision        Where the package was approved.
 * @property {string} expectedLicence SPDX licence expected at installation (verified then by check:licences).
 * @property {string} note
 */

/**
 * Third-party packages approved for use by product code. A package may appear
 * in a module's `packages` list only if it is approved here. Approval does not
 * install anything: the package must also become a runtime dependency in
 * package.json, which happens in the milestone that needs it.
 * @type {Readonly<Record<string, Readonly<ApprovedPackage>>>}
 */
export const APPROVED_PACKAGES = Object.freeze({
  zod: Object.freeze({
    decision: 'Approved stack: input validation with Zod',
    expectedLicence: 'MIT',
    note: 'Schemas live in domain; other modules use them through domain. Installed in M1 as an exact runtime dependency (4.6.7).',
  }),
  '@actsecurity/iam-simulate': Object.freeze({
    decision: 'IAM evaluator behind the Evaluator adapter, subject to conformance',
    expectedLicence: 'AGPL-3.0-or-later',
    note: 'Adapters only; covered by the licence exception in tools/supply-chain/licence-policy.mjs. Exactly 0.1.214; a devDependency in M2a (test-only harness), an exact runtime dependency from M2b (production evaluator adapter and worker).',
  }),
});

/**
 * Node built-ins that modules WITHOUT I/O rights (io: false) may import: pure
 * computation only. This is an allowlist, so built-ins added by future Node
 * releases are forbidden in the core until reviewed. Modules with io: true may
 * import any built-in except FORBIDDEN_BUILTINS.
 */
export const PURE_BUILTINS = Object.freeze([
  'assert',
  'assert/strict',
  'buffer',
  'crypto',
  'events',
  'string_decoder',
  'url',
  'util',
]);

/** Built-ins forbidden everywhere (dynamic code evaluation). */
export const FORBIDDEN_BUILTINS = Object.freeze(['vm']);
