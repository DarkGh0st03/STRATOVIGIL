// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Whether Amazon EC2 can open the session of an instance with a role (M4d).
 *
 * No principal of an account makes this call, so it is not a request that can
 * be classified. The question has two answers here: established, or not. It is
 * established when one statement of the trust policy allows the service to
 * assume the role without a condition, no statement of it may deny that, and
 * no resource control policy other than the one AWS attaches takes part.
 * Anything else, a missing Allow too, leaves the step unknown. The policies of
 * the service principal are not asked for: service control policies are about
 * the principals of an account.
 */
import type { RequestSpec, Snapshot } from '../domain/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { loadDocuments } from './evaluate.js';
import { resolvePolicies } from './resolver.js';

const SERVICE = 'ec2.amazonaws.com';
const ACTION = 'sts:assumerole';

type Rec = Readonly<Record<string, unknown>>;
const isRecord = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);
const texts = (v: unknown): string[] | null => {
  const list: unknown[] = Array.isArray(v) ? v : [v];
  return list.every((x) => typeof x === 'string') ? list : null;
};
/**
 * Whether an action element with `*` and `?` covers the assumption of a role.
 * It keeps the places of the name that the element can have reached so far: a
 * regular expression made from a policy can take hours on one written for that.
 */
function covers(pattern: string): boolean {
  let ends = new Set([0]);
  for (const c of pattern.toLowerCase()) {
    const next = new Set<number>();
    if (c === '*') for (let i = Math.min(...ends); i <= ACTION.length; i++) next.add(i);
    else for (const i of ends) if (i < ACTION.length && (c === '?' || ACTION[i] === c)) next.add(i + 1);
    if (next.size === 0) return false;
    ends = next;
  }
  return ends.has(ACTION.length);
}

/** A statement that allows the service to assume the role, whatever the request. */
function allows(s: Rec): boolean {
  if (s['Effect'] !== 'Allow' || !Object.keys(s).every((k) => ['Sid', 'Effect', 'Principal', 'Action'].includes(k))) return false;
  const principal = s['Principal'];
  return isRecord(principal) && texts(principal['Service'])?.includes(SERVICE) === true && texts(s['Action'])?.some(covers) === true;
}

/** Whether a statement is certainly no denial of the assumption by the service. */
function harmless(s: Rec): boolean {
  if (s['Effect'] === 'Allow') return true;
  if (s['Effect'] !== 'Deny') return false;
  const actions = Object.hasOwn(s, 'NotAction') ? null : texts(s['Action']);
  if (actions?.some(covers) === false) return true;
  const principal = s['Principal'];
  if (!isRecord(principal) || Object.hasOwn(s, 'NotPrincipal')) return false;
  return Object.values(principal).every((v) => texts(v)?.every((p) => p !== '*' && !p.toLowerCase().startsWith('ec2.')) === true);
}

/** Whether the trust policy, as a document, lets the service assume the role in every request. */
export function trustsService(document: unknown): boolean {
  if (!isRecord(document)) return false;
  const body = document['Statement'];
  const statements: unknown[] = Array.isArray(body) ? body : [body];
  return statements.every(isRecord) && statements.every(harmless) && statements.some(allows);
}

/** Whether the service can assume the role a request passes, in the state of this snapshot. Null: it can; otherwise why that is not established. */
export async function serviceTrustOpen(input: { readonly snapshot: Snapshot; readonly passes: RequestSpec; readonly store: ArtifactStore }): Promise<string | null> {
  const resolution = resolvePolicies(input.snapshot, { ...input.passes, action: 'sts:AssumeRole' });
  const [trust, rcp] = (['trust', 'rcp'] as const).map((c) => resolution.coverage.find((x) => x.policyClass === c));
  if (resolution.inputErrors.length > 0 || trust?.applicability !== 'applicable' || trust.completeness !== 'complete') return 'the trust policy of the role is not established';
  if (rcp === undefined || (rcp.applicability !== 'not-applicable' && (rcp.applicability !== 'applicable' || rcp.completeness !== 'complete' || resolution.policies.some((p) => p.policyClass === 'rcp')))) return 'a resource control policy may take part';
  const policies = resolution.policies.filter((p) => p.policyClass === 'trust');
  const loaded = await loadDocuments(input.store, { ...resolution, policies });
  const documents = loaded.ok ? policies.map((p) => loaded.documents.get(p.entryId)) : [];
  return documents.length === 1 && trustsService(documents[0]) ? null : `the trust policy does not let ${SERVICE} assume the role in every request`;
}
