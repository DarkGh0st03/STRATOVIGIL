// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification part of the MC4 corpus: real claims of the engine about
 * synthetic requests and histories, and one targeted corruption for each
 * entry. The committed files are in mutation-corpus/valid/ and
 * mutation-corpus/classification/; classification-corpus.test.ts compares
 * them with what is derived here and runs them.
 */
import type { HistoryClassification, RequestClassification } from '../../src/domain/index.js';
import type { HistoryCase } from './history-classification-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, trusts, type Case } from './request-world.js';
import { MEMBER, OUTSIDE } from '../validation/world.js';

const team = 'aws:PrincipalTag/team';
const teams = [allow({ StringEquals: { [team]: 'blue' } }), allow({ StringNotEquals: { [team]: 'blue' } })];
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const elsewhere = doc(deny({ StringEquals: { 'aws:PrincipalAccount': OUTSIDE } }));

/**
 * One request each: allowed in three regions, denied for want of a grant,
 * denied by a statement with conditions left open, dependent on one key; and
 * five that are unknown: one passes a session tag where the policies allow
 * only the role assumption, two leave open whether they do, by a domain and by
 * the environment, one tests a list as a single value, one has a trust policy
 * with NotPrincipal. The last one is denied by a permissions boundary.
 */
export const REQUEST_BASES = {
  allowed: { inline: { a: doc(...teams), b: elsewhere } },
  denied: { inline: { a: doc(allow(undefined, { Resource: CALLER })) } },
  refused: { inline: { a: doc(allow({ StringEqualsIgnoreCase: { [team]: 'x' } }), allow({ StringEquals: { 'aws:PrincipalTag/n': '1' }, NumericEquals: { 'aws:PrincipalTag/n': '1' } }), deny()) } },
  tagged: { spec: { declaredContext: [assumed('aws:TagKeys', ['team'])] } },
  loose: { inline: { a: doc(allow(), deny({ StringEquals: { 'aws:PrincipalOrgPaths': 'o-1/a/' }, StringLike: { 'aws:PrincipalOrgPaths': 'o-1/b*' } })) } },
  excluded: { trust: doc(trusts(), { Effect: 'Deny', NotPrincipal: { AWS: CALLER }, Action: 'sts:AssumeRole' }) },
  depends: { trust: doc(trusts({ IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } })), inline: { a: doc(...teams), b: elsewhere }, spec: { declaredContext: [environment('aws:SourceIp', 'network')] } },
  taggable: { domains: [{ key: 'aws:TagKeys', valued: 'multi', absent: true, empty: false, values: ['team'], assumptionId: 'tags' }] },
  sourced: { spec: { declaredContext: [environment('sts:SourceIdentity', 'who')] } },
  bounded: {
    world: {
      principals: [
        { arn: CALLER, type: 'role', trust: doc(trusts()), inline: { ask: doc(allow()) }, boundary: LIMIT },
        { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
      ],
      managedPolicies: [{ arn: LIMIT, doc: doc(allow(undefined, { Action: 'sts:TagSession' })) }],
    },
  },
} satisfies Record<string, Case>;

/** `history`: the session writes a policy that denies its next step. */
export const HISTORY_BASE: HistoryCase = { changes: [{ op: 'put', name: 'stop', document: doc(deny()) }] };
/** `walk`: two role assumptions, both allowed, the first one in three regions. */
export const WALK_BASE = { steps: 2, inline: { a: doc(...teams) } } as const;

export type RequestBase = keyof typeof REQUEST_BASES;
export type HistoryBase = 'history' | 'walk';
export type Base = RequestBase | HistoryBase;
export const HISTORY_BASES: readonly HistoryBase[] = ['history', 'walk'];
export const BASES: readonly Base[] = [...(Object.keys(REQUEST_BASES) as RequestBase[]), ...HISTORY_BASES];

export interface Corruption {
  readonly id: string;
  readonly category: 'omitted-region' | 'wrong-context-justification' | 'dc-without-coverage' | 'hidden-truncation' | 'state-digest-mismatch' | 'malformed-structure';
  readonly base: Base;
  readonly verdict: 'FAILED' | 'INCONCLUSIVE';
  /** The check that has to notice it. */
  readonly check: string;
  readonly description: string;
  /** Changes a private copy of the valid claim. */
  readonly change: (claim: never) => void;
}

/** A part the corruption is about; its absence is a defect of the corpus, never a silent no-op. */
function must<T>(value: T | null | undefined): T {
  if (value === null || value === undefined) throw new Error('the valid claim has no such part');
  return value;
}
const regionsOf = (c: RequestClassification, key: string) => {
  const k = must(c.regions?.keys.find((x) => x.key === key));
  if (k.status !== 'split') throw new Error(`${key} is not split`);
  return k.regions;
};
const TEAM = 'aws:principaltag/team';
const NOTHING_UNDECLARED = 'model-no-undeclared-session-elements';
const UNDECLARED = 'session tags, source identity and provided contexts that the request does not declare are neither passed nor inherited';
/** The claim about one cell the engine leaves unknown, turned into an Allow. */
const allowed = (c: RequestClassification): void => {
  Object.assign(must(c.cells[0]), { decision: 'allow', basis: null, decisive: [{ policy: 0, statement: 0 }] });
  c.engineStatus = 'allowed-in-every-region';
  c.reasons = [];
  c.assumptions.push({ assumptionId: NOTHING_UNDECLARED, subject: UNDECLARED });
};
const OTHER = '0'.repeat(64);
/** One cell fewer in the declared count. */
const fewer = (c: RequestClassification): void => { c.cellCount = must(c.cellCount) - 1; };
const positionOf = (c: HistoryClassification, stepId: string): HistoryClassification['positions'][number] => must(c.positions.find((p) => p.stepId === stepId));
const claimAt = (c: HistoryClassification, stepId: string): RequestClassification => must(positionOf(c, stepId).classification);

const request = (category: Corruption['category'], base: RequestBase, id: string, check: string, description: string, change: (c: RequestClassification) => void, verdict: Corruption['verdict'] = 'FAILED'): Corruption => ({ id, category, base, verdict, check, description, change });
const history = (category: Corruption['category'], base: HistoryBase, id: string, check: string, description: string, change: (c: HistoryClassification) => void, verdict: Corruption['verdict'] = 'FAILED'): Corruption => ({ id, category, base, verdict, check, description, change });

export const CORRUPTIONS: readonly Corruption[] = [
  request('omitted-region', 'allowed', 'r01-region-removed', 'regions', 'the region of the absent key is removed, with its cell', (c) => { regionsOf(c, TEAM).pop(); c.cells.pop(); fewer(c); must(c.keys[0]).regions -= 1; }),
  request('omitted-region', 'allowed', 'r02-cell-removed', 'cells', 'one cell is removed and the count adjusted', (c) => { c.cells.pop(); fewer(c); }),
  request('omitted-region', 'allowed', 'r03-key-removed', 'regions', 'the only open key is removed, one cell stands for all', (c) => { must(c.regions).keys = must(c.regions).keys.filter((k) => k.key !== TEAM); c.keys = []; c.cells = [{ ...must(c.cells[0]), regions: [] }]; c.cellCount = 1; }),
  request('omitted-region', 'allowed', 'r04-regions-merged', 'regions', 'two regions are replaced by one with the truths of the first', (c) => { const r = regionsOf(c, TEAM); r.splice(0, 2, must(r[0])); c.cells.pop(); fewer(c); must(c.keys[0]).regions -= 1; }),
  request('omitted-region', 'allowed', 'r05-cell-repeated', 'cells', 'a cell is replaced by a copy of another one', (c) => { c.cells[1] = structuredClone(must(c.cells[0])); }),
  request('omitted-region', 'depends', 'r06-denied-regions-removed', 'cells', 'only the allowed cells are kept and the status follows them', (c) => { c.cells = c.cells.filter((x) => x.decision === 'allow'); c.cellCount = c.cells.length; c.engineStatus = 'allowed-in-every-region'; }),
  history('omitted-region', 'walk', 'r07-cell-of-a-position-removed', 'position:states', 'a cell of one position is removed and both counts adjusted', (c) => { const p = claimAt(c, 's2'); p.cells.pop(); fewer(p); c.cells -= 1; }),

  request('wrong-context-justification', 'depends', 'j01-assumption-dropped', 'assumptions', 'the assumption that no endpoint takes part is not listed', (c) => { c.assumptions = c.assumptions.filter((a) => a.assumptionId !== 'no-endpoint'); }),
  request('wrong-context-justification', 'depends', 'j02-assumption-renamed', 'assumptions', 'an assumption is listed under another name', (c) => { must(c.assumptions.find((a) => a.assumptionId === 'no-endpoint')).assumptionId = 'documented'; }),
  request('wrong-context-justification', 'allowed', 'j03-fixed-key-changed', 'fixed', 'the account of the caller is given another value', (c) => { must(c.fixed[0]).states.values = [OUTSIDE]; }),
  request('wrong-context-justification', 'allowed', 'j04-fixed-key-hidden', 'fixed', 'a key with one state is not listed', (c) => { c.fixed.pop(); }),
  request('wrong-context-justification', 'depends', 'j05-unknown-called-environmental', 'keys', 'a tag nobody declared is called environmental', (c) => { must(c.keys.find((k) => k.key === TEAM)).classification = 'V'; }),
  request('wrong-context-justification', 'depends', 'j06-states-narrowed', 'regions', 'the source address is said to be always present', (c) => { must(c.regions?.keys.find((k) => k.key === 'aws:sourceip')).states.absent = false; }),
  request('wrong-context-justification', 'allowed', 'j07-unknown-called-assumed', 'regions', 'the states of an unknown key are said to be assumed', (c) => { must(c.regions?.keys.find((k) => k.key === TEAM)).states.classification = 'D'; }),
  request('wrong-context-justification', 'tagged', 'j08-tag-without-its-permission', 'cell:0', 'a request that passes a session tag is said to be allowed by policies that allow only the role assumption', allowed, 'INCONCLUSIVE'),
  request('wrong-context-justification', 'allowed', 'j09-assumption-hidden', 'assumptions', 'an Allow does not list that undeclared session elements are supposed absent', (c) => { c.assumptions = c.assumptions.filter((a) => a.assumptionId !== NOTHING_UNDECLARED); }),
  request('wrong-context-justification', 'allowed', 'j10-assumption-in-other-words', 'assumptions', 'the text of an assumption says that the call will succeed', (c) => { must(c.assumptions.find((a) => a.assumptionId === NOTHING_UNDECLARED)).subject = 'The call is authorized and will succeed.'; }),
  request('wrong-context-justification', 'depends', 'j11-assumption-about-something-else', 'assumptions', 'an assumption is said to be about another source', (c) => { must(c.assumptions.find((a) => a.assumptionId === 'no-endpoint')).subject = 'policy class scp'; }),
  request('wrong-context-justification', 'allowed', 'j12-assumption-listed-twice', 'assumptions', 'an assumption is listed twice', (c) => { c.assumptions.push(structuredClone(must(c.assumptions[0]))); }),

  request('dc-without-coverage', 'denied', 'g01-source-incomplete', 'coverage', 'a denial for want of a grant although the identity policies are said to be incomplete', (c) => { must(c.coverage.find((x) => x.policyClass === 'identity')).completeness = 'unknown'; }),
  request('dc-without-coverage', 'denied', 'g02-source-not-applicable', 'coverage', 'the trust policy is said not to apply', (c) => { Object.assign(must(c.coverage.find((x) => x.policyClass === 'trust')), { applicability: 'not-applicable', completeness: 'not-applicable' }); }),
  request('dc-without-coverage', 'denied', 'g03-source-left-out', 'coverage', 'the row of the service control policies is missing', (c) => { c.coverage = c.coverage.filter((x) => x.policyClass !== 'scp'); }),
  request('dc-without-coverage', 'denied', 'g04-other-basis', 'cell:0', 'the denial is said to come from a filter that is not there', (c) => { must(c.cells[0]).basis = 'complete-filter'; }),
  request('dc-without-coverage', 'denied', 'g05-explicit-without-a-statement', 'cell:0', 'the missing grant is said to be an explicit denial', (c) => { must(c.cells[0]).basis = 'explicit-deny'; }),
  request('dc-without-coverage', 'denied', 'g06-policy-left-out', 'policies', 'a policy that takes part is not listed', (c) => { c.policies.pop(); }),

  request('dc-without-coverage', 'bounded', 'g07-boundary-left-out', 'policies', 'the permissions boundary of the caller is not listed, and is said not to apply', (c) => { c.policies = c.policies.filter((p) => p.policyClass !== 'permissions-boundary'); Object.assign(must(c.coverage.find((x) => x.policyClass === 'permissions-boundary')), { applicability: 'not-applicable', completeness: 'not-applicable' }); }),
  request('dc-without-coverage', 'bounded', 'g08-boundary-said-to-allow', 'cell:0', 'the request is said to be allowed although the boundary has no statement for it', allowed),

  request('hidden-truncation', 'refused', 't01-unread-condition-hidden', 'reasons', 'a condition that was not read is not among the reasons', (c) => { c.reasons = c.reasons.filter((r) => r.code !== 'condition-not-read'); }),
  request('hidden-truncation', 'refused', 't02-unsplit-key-hidden', 'reasons', 'a key that was not split is not among the reasons', (c) => { c.reasons = c.reasons.filter((r) => r.code !== 'key-not-split'); }),
  request('hidden-truncation', 'refused', 't03-unread-in-the-proof-hidden', 'regions', 'the proof does not declare a condition that cannot be read', (c) => { must(c.regions).unread = []; c.reasons = c.reasons.filter((r) => r.code !== 'condition-not-read'); }),
  request('hidden-truncation', 'allowed', 't04-bound-below-the-cells', 'cells', 'more cells than the declared bound', (c) => { c.limits.maxCells = 2; }),
  history('hidden-truncation', 'walk', 't05-position-removed', 'positions', 'the last position is removed and the cells adjusted', (c) => { c.cells -= must(c.positions.pop()?.classification).cells.length; }),
  history('hidden-truncation', 'history', 't06-unknown-position-removed', 'positions', 'a position with an unknown answer is removed', (c) => { const at = c.positions.findIndex((p) => p.classification === null); c.positions.splice(at, 1); }),
  history('hidden-truncation', 'walk', 't07-cells-understated', 'cells', 'fewer cells are declared than the positions have', (c) => { c.cells -= 1; }),
  history('hidden-truncation', 'history', 't08-unknown-called-allowed', 'status', 'a history with unknown positions is said to be allowed at every position', (c) => { c.engineStatus = 'allowed-at-every-position'; c.decidedBy = null; }),
  request('hidden-truncation', 'loose', 't09-list-read-as-one-value', 'regions', 'a list tested without a set operator is said to be read, and the request to be allowed', (c) => { allowed(c); must(c.regions).unread = []; }),
  request('hidden-truncation', 'loose', 't10-unread-list-ignored', 'cell:0', 'the conditions on a list are declared unread, and the request is said to be allowed all the same', allowed, 'INCONCLUSIVE'),
  request('hidden-truncation', 'excluded', 't11-notprincipal-ignored', 'policies', 'a trust policy with NotPrincipal, which AWS does not allow there, is said to allow the request', allowed, 'INCONCLUSIVE'),
  request('hidden-truncation', 'taggable', 't12-possible-tag-hidden', 'cell:0', 'the request is said to be allowed, with nothing left open, although its declared domain lets it pass a session tag', allowed, 'INCONCLUSIVE'),
  request('hidden-truncation', 'sourced', 't13-environmental-identity-hidden', 'cell:0', 'the request is said to be allowed, with nothing left open, although the environment decides whether it passes a source identity', allowed, 'INCONCLUSIVE'),
  request('hidden-truncation', 'refused', 't14-reason-for-an-unsplit-key-changed', 'reasons', 'a key that was not split is given another reason', (c) => { must(c.reasons.find((r) => r.code === 'key-not-split')).source = 'nothing is left open'; }),
  request('hidden-truncation', 'refused', 't15-reason-at-another-stage', 'reasons', 'a condition that was not read is said to be a matter of the budget', (c) => { must(c.reasons.find((r) => r.code === 'condition-not-read')).stage = 'budget'; }),
  request('hidden-truncation', 'refused', 't16-reason-listed-twice', 'reasons', 'a condition that was not read is listed twice', (c) => { c.reasons.push(structuredClone(must(c.reasons.find((r) => r.code === 'condition-not-read')))); }),

  request('state-digest-mismatch', 'allowed', 's01-other-snapshot', 'binding:snapshot', 'the digest of another snapshot', (c) => { c.binding.snapshotDigest = OTHER; }),
  request('state-digest-mismatch', 'allowed', 's02-other-configuration', 'binding:snapshot', 'the digest of another configuration', (c) => { c.binding.semanticConfigDigest = OTHER; }),
  request('state-digest-mismatch', 'allowed', 's03-other-request', 'binding:request', 'the digest of another request', (c) => { c.binding.specDigest = OTHER; }),
  request('state-digest-mismatch', 'depends', 's04-other-domains', 'binding:domains', 'the digest of other declared domains', (c) => { c.binding.domainsDigest = OTHER; }),
  request('state-digest-mismatch', 'allowed', 's05-other-profile', 'binding:profile', 'the digest of another semantic profile', (c) => { c.binding.profileDigest = OTHER; }),
  request('state-digest-mismatch', 'allowed', 's06-other-document', 'policies', 'the digest of another policy document', (c) => { must(c.policies[0]).sha256 = OTHER; }),
  request('state-digest-mismatch', 'allowed', 's07-older-rules', 'versions', 'rules this verifier does not know', (c) => { c.versions.classifier = '0.0.1'; }, 'INCONCLUSIVE'),
  request('state-digest-mismatch', 'allowed', 's13-other-policy-name', 'policies', 'a policy that takes part has the name of no policy of the evidence', (c) => { must(c.policies[0]).entryId = 'reviewed-and-approved'; }),
  history('state-digest-mismatch', 'walk', 's08-claim-of-another-position', 'position:states', 'the claim of one position is given to another one', (c) => { positionOf(c, 's3').classification = structuredClone(claimAt(c, 's2')); c.cells = c.positions.reduce((n, p) => n + (p.classification?.cells.length ?? 0), 0); }),
  history('state-digest-mismatch', 'history', 's09-state-before-the-change', 'position:states', 'the last request is bound to the state before the change', (c) => { claimAt(c, 's2').binding.snapshotDigest = c.binding.snapshotDigest; }),
  history('state-digest-mismatch', 'history', 's10-other-written-document', 'binding:requests', 'the digest of other written documents', (c) => { c.binding.documentsDigest = OTHER; }),
  history('state-digest-mismatch', 'history', 's11-other-record', 'binding:history', 'the record of another verification', (c) => { c.binding.historyVerification.sha256 = OTHER; }),
  history('state-digest-mismatch', 'history', 's12-other-profile', 'binding:profile', 'the digest of another semantic profile', (c) => { c.binding.profileDigest = OTHER; }),

  request('malformed-structure', 'allowed', 'c01-authorization', 'structure', 'the claim says it is an authorization', (c) => { Object.assign(c, { authorization: 'established' }); }),
  request('malformed-structure', 'allowed', 'c02-unknown-member', 'structure', 'an unknown member', (c) => { Object.assign(c, { verified: true }); }),
  request('malformed-structure', 'denied', 'c03-denial-without-basis', 'structure', 'a denial without a basis', (c) => { must(c.cells[0]).basis = null; }),
  history('malformed-structure', 'walk', 'c04-authorization', 'structure', 'the claim says it is an authorization', (c) => { Object.assign(c, { authorization: 'established' }); }),
  history('malformed-structure', 'history', 'c05-denial-without-step', 'structure', 'a denial that names no step', (c) => { c.decidedBy = null; }),
];

/** Where the committed files are, inside the corpus directory. */
export const validPath = (base: Base): string => `valid/classification-${base}.json`;
export const entryPath = (c: Pick<Corruption, 'base' | 'id'>): string => `classification/${c.base}/${c.id}.json`;
