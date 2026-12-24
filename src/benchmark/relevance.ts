// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classes of evidence that a declared path may need (M7b, MC7): an upper
 * bound from the path, the catalog and the registry. No result and no label
 * is read. What cannot be determined is relevant, so a family or a request
 * context that is not covered makes every class relevant.
 *
 * The bound is by class: evidence about a principal outside the path can still
 * count, for example for a name that was given again. What each principal of
 * the path needs is in `needed-evidence.ts`.
 */
import { EVIDENCE_KINDS, FR37_FAMILIES, STEP_FAMILY, type CandidatePath, type EvidenceClass } from '../domain/index.js';
import { CATALOG, REGISTRY, type ApplicabilityRule, type RegistryEntry, type TransitionFamily } from '../transitions/index.js';

export const RELEVANCE_VERSION = '0.2.0';

const ORGANIZATION: readonly EvidenceClass[] = ['account-membership', 'organization', 'organizational-unit', 'org-policy', 'slot-listing'];
/** What says whether a policy class applies and what it holds. A session policy comes with the request, and so does an endpoint policy; for an object it can also come from the evidence, and there every class is relevant already. */
const EVIDENCE_OF: Readonly<Record<ApplicabilityRule, readonly EvidenceClass[]>> = Object.freeze({
  'principal-identity': ['identity-inline', 'identity-managed-attachment', 'managed-policy', 'slot-listing'],
  'identity-group': [],
  'resource-policy': ['resource', 'resource-policy', 'slot-listing'],
  'trust-policy': ['trust-policy'],
  'permissions-boundary': ['permissions-boundary', 'managed-policy'],
  'session-policy': [],
  scp: [...ORGANIZATION, 'scp-attachment'],
  rcp: [...ORGANIZATION, 'rcp-attachment'],
  'vpc-endpoint': [],
});
/** Who and what the request names. */
const ALWAYS: readonly EvidenceClass[] = ['account', 'principal', 'session'];

const ROLE = /^arn:[^:]*:iam::[^:]*:role\//;

export interface RelevanceSources {
  readonly catalog: readonly TransitionFamily[];
  readonly registry: readonly RegistryEntry[];
}

/** What the catalog says of the family of a transition, under its own name or that of its step, and nothing for a family that a candidate cannot name. */
function declaredFamily(family: string, catalog: readonly TransitionFamily[]): TransitionFamily | undefined {
  if (!(FR37_FAMILIES as readonly string[]).includes(family)) return undefined;
  const names = [family, ...Object.entries(STEP_FAMILY).flatMap(([step, name]) => (name === family ? [step] : []))];
  return catalog.find((f) => names.includes(f.familyId));
}

/** The registry entries of a family, or null when something about it is not covered. */
function contextsOf(family: TransitionFamily | undefined, registry: readonly RegistryEntry[]): readonly RegistryEntry[] | null {
  if (family?.status !== 'request-context' || family.requestContexts.length === 0) return null;
  const entries = family.requestContexts.map((c) => registry.find((e) => e.entryId === c.registryEntry));
  const known = entries.flatMap((e) => (e === undefined || e.unmodelled.length > 0 ? [] : [e]));
  return known.length === entries.length ? known : null;
}

/** The kinds of evidence any transition of a path may need, sorted. */
export function relevantEvidence(path: Pick<CandidatePath, 'transitions'>, { catalog, registry }: RelevanceSources = { catalog: CATALOG, registry: REGISTRY }): readonly string[] {
  const kinds = new Set<string>();
  for (const { family, actor } of path.transitions) {
    const declared = declaredFamily(family, catalog);
    const entries = contextsOf(declared, registry);
    if (declared === undefined || entries === null) return [...EVIDENCE_KINDS].sort();
    const rules = entries.flatMap((e) => e.classes.map((c) => c.applicability));
    for (const c of [...ALWAYS, ...declared.requiredEvidence, ...rules.flatMap((r) => EVIDENCE_OF[r])]) kinds.add(`snapshot:${c}`);
    // Roles and their sessions are in no group. Any other actor may be a user.
    if (rules.includes('identity-group') && !(actor.kind === 'principal' && ROLE.test(actor.arn))) for (const k of EVIDENCE_KINDS) if (k.startsWith('groups:')) kinds.add(k);
  }
  return [...kinds].sort();
}

/** The families whose need is bounded by less than every class, for a reader of the bound. */
export const boundedFamilies = (sources: RelevanceSources = { catalog: CATALOG, registry: REGISTRY }): readonly string[] =>
  FR37_FAMILIES.filter((family) => contextsOf(declaredFamily(family, sources.catalog), sources.registry) !== null);
