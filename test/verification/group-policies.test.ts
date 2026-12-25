// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The policies of the groups of an IAM user in a request (M4c): with complete
 * evidence they decide as the user's own do; with anything less than complete
 * evidence nothing but an explicit denial is concluded by the engine, and
 * nothing at all is confirmed. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type ExposedClassification } from '../../src/application/request-exposure.js';
import { requestUncertainty } from '../../src/application/uncertainty.js';
import type { GroupEvidence } from '../../src/domain/index.js';
import { OPERATION_CATALOG } from '../../src/transitions/index.js';
import { classifyHistory, classifyRequest, fragmentProfile, fragmentProfileDigest, prepareGroupSources } from '../../src/validation/index.js';
import { EvidenceView } from '../../src/verification/evidence-view.js';
import { groupPolicies } from '../../src/verification/group-policies.js';
import { verifyHistoryClassification, verifyRequestClassification } from '../../src/verification/index.js';
import { U, gid, uid } from '../evidence/group-world.js';
import { world as m1World } from '../evidence/m1-adapter-world.js';
import { MEMBER, buildWorld } from '../validation/world.js';
import { ADMIN, BOB, BOB_ID, DESCRIBED, DEV, LATER, LISTED, OPS, groupWorld, groupsOf, joined, suppliedByUser, type GroupCase } from './group-request-world.js';
import { historyCase, type HistoryCase } from './history-classification-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, supplied, trusts } from './request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

async function ask(c: GroupCase): Promise<ExposedClassification> {
  const r = await classifySuppliedRequest(suppliedByUser(c, evaluator));
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const seen = (e: ExposedClassification): unknown => [e.classification.engineStatus, e.verification.verificationStatus, e.outcome];
const sources = (e: ExposedClassification): string => e.reasons.filter((r) => r.code === 'source-not-complete').map((r) => r.source).join(' | ');
const ASK = { ask: doc(allow()) };
const NO = { no: doc(deny()) };

describe('complete evidence about the groups', () => {
  const cases: Readonly<Record<string, readonly [GroupCase, string, string]>> = {
    'a grant of a group is a grant of its member': [{ ops: ASK }, 'allowed-in-every-region', 'VALIDATED'],
    'the default version of a managed policy counts': [{ managed: doc(allow()) }, 'allowed-in-every-region', 'VALIDATED'],
    'a denial of a group stands against the own grant': [{ inline: ASK, ops: NO }, 'denied-in-every-region', 'REJECTED'],
    'no source grants': [{}, 'denied-in-every-region', 'REJECTED'],
    'a group of others does not count': [{ dev: ASK }, 'denied-in-every-region', 'REJECTED'],
    'the denial of a group of others does not count': [{ ops: ASK, dev: NO }, 'allowed-in-every-region', 'VALIDATED'],
    'a member of no group has the own policies': [{ groups: [], opsMembers: [], devMembers: [], inline: ASK, ops: NO }, 'allowed-in-every-region', 'VALIDATED'],
    'two groups, and the denial of one': [{ groups: [OPS, DEV], opsMembers: [{ arn: BOB, userId: BOB_ID }], devMembers: [{ arn: BOB, userId: BOB_ID }], ops: ASK, dev: NO }, 'denied-in-every-region', 'REJECTED'],
    'the listings of the members may be missing': [{ groups: [OPS], ops: ASK }, 'allowed-in-every-region', 'VALIDATED'],
    'the trust policy still has to grant': [{ ops: ASK, trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }) }, 'denied-in-every-region', 'REJECTED'],
    'a condition of a group policy is read as any other': [{ ops: { ask: doc(allow({ StringEquals: { 'aws:username': 'bob' } })) } }, 'allowed-in-every-region', 'VALIDATED'],
    'and denies when it does not hold': [{ ops: { ask: doc(allow({ StringEquals: { 'aws:username': 'alice' } })) } }, 'denied-in-every-region', 'REJECTED'],
    'the type of the principal is known': [{ ops: { ask: doc(allow({ StringEquals: { 'aws:PrincipalType': 'User' } })) } }, 'allowed-in-every-region', 'VALIDATED'],
    'a declared environmental key decides': [{ ops: { ask: doc(allow({ StringEquals: { 'aws:RequestedRegion': 'eu-west-1' } })) }, domains: [{ key: 'aws:RequestedRegion', valued: 'single', absent: false, empty: false, values: ['eu-west-1', 'us-east-1'], assumptionId: 'regions' }] }, 'depends-on-context', 'CONDITIONAL'],
  };
  it.each(Object.entries(cases))('%s', async (_name, [c, engine, outcome]) => {
    const e = await ask(c);
    expect(e.verification.checks.filter((x) => x.status !== 'pass')).toEqual([]);
    expect(seen(e)).toEqual([engine, 'VERIFIED', outcome]);
    expect(e.classification.coverage.find((x) => x.policyClass === 'identity-group')).toEqual({ policyClass: 'identity-group', applicability: 'applicable', completeness: 'complete' });
  });

  it('names the statement of the group that decides', async () => {
    const e = await ask({ inline: { other: doc(allow(undefined, { Action: 'sts:TagSession' })) }, ops: { ...ASK, ...NO } });
    const [cell] = e.classification.cells;
    expect(cell?.decisive.map((d) => e.classification.policies[d.policy])).toMatchObject([{ policyClass: 'identity-group', entryId: expect.stringMatching(/^group:\d:inline:no$/u) as unknown }]);
  });
});

describe('the names of the policies of groups', () => {
  it('are those of the evidence, each with a number of its own', async () => {
    const me = [{ arn: BOB, userId: BOB_ID }];
    const input = suppliedByUser({ groups: [OPS, DEV], opsMembers: me, devMembers: me, ops: { ask: doc(allow()), more: doc(allow()) }, dev: { ask: doc(allow()) }, managed: doc(allow()) }, evaluator);
    const r = await classifySuppliedRequest(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    const claim = r.value.classification;
    const named = claim.policies.flatMap((p, i) => (p.policyClass === 'identity-group' ? [{ i, name: p.entryId }] : []));
    expect(named.map((x) => x.name.replace(/^group:\d:/u, '')).sort()).toEqual(['inline:ask', 'inline:ask', 'inline:more', `managed:${ADMIN}`]);
    expect(named.map((x) => x.name.split(':')[1]).sort()).toEqual(['0', '1', '2', '3']);
    expect(seen(r.value)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    const said = async (name: (own: string) => string): Promise<void> => {
      for (const { i, name: own } of named) {
        const copy = structuredClone(claim);
        (copy.policies[i] as { entryId: string }).entryId = name(own);
        const v = await verifyRequestClassification({ classification: copy, spec: input.spec, domains: input.domains, snapshot: input.snapshot, profileDigest: fragmentProfileDigest(fragmentProfile()), read: async (ref) => { const x = await input.store.read(ref); return x.ok ? x.value : null; }, evaluator, groupEvidence: input.groupEvidence.evidence });
        expect([name(own), v.status, v.checks.filter((c) => c.status !== 'pass').map((c) => c.id)]).toEqual([name(own), 'FAILED', ['policies']]);
      }
    };
    await said(() => 'reviewed');
    await said((own) => `${own}x`);
    await said((own) => own.replace(/:\d:/u, ':4:'));
    await said((own) => own.replace(/:(\d):/u, ':0$1:'));
    // A number that another policy has.
    await said((own) => own.replace(/:(\d):/u, (_m, d: string) => `:${String((Number(d) + 1) % 4)}:`));
  });
});

describe('evidence that is not complete', () => {
  const member = [{ arn: BOB, userId: BOB_ID }];
  /** The change, and what the reason says. */
  const gaps: Readonly<Record<string, readonly [GroupCase, RegExp]>> = {
    'the groups of the user were not listed': [{ groups: null, opsMembers: member, devMembers: [] }, /groups of the user are not completely known/u],
    'the listing of the groups is truncated': [{ groupsTruncated: true }, /groups of the user are not completely known/u],
    'the listing of the groups is not fresh': [{ groupsAt: '2026-11-01T00:00:00Z' }, /groups of the user are not completely known/u],
    'a group lists the user, which does not list the group': [{ devMembers: member }, /\(conflict, membership-contradicted\)/u],
    'the user lists a group that does not list it': [{ opsMembers: [] }, /\(conflict, membership-contradicted\)/u],
    'the group was described only after the listing, and has no listing of its own': [{ groups: [OPS], devDescribedAt: LATER }, /not established/u],
    'the group of the listing was deleted and made again': [{ groups: [{ arn: OPS.arn, groupId: gid(9) }], opsMembers: [], devMembers: [] }, /not /u],
    'the inline policies of the group are not all listed': [{ inlineTruncated: true }, /policies \(group-inline-policy\).*not completely known/u],
    'the managed policies of the group are not all listed': [{ managedListing: 'truncated' }, /policies \(group-managed-attachment\).*not completely known/u],
    'the managed policies of the group were not listed': [{ managedListing: 'missing' }, /policies \(group-managed-attachment\).*not completely known/u],
    'the default version of a managed policy is not known': [{ managed: doc(allow()), defaultVersion: 'unknown' }, /default version is not known|not one current identity/u],
    'a document was rejected': [{ ops: { ask: '{"Version":"2012-10-17","Version":"2012-10-17","Statement":[]}' } }, /document rejected \(never treated as empty\)/u],
    'a document has two contents': [{ more: (w) => { w.inlineListing(OPS.arn, ['ask'], { groupId: OPS.groupId, at: LISTED }); w.inlinePolicy(OPS.arn, 'ask', w.doc('other.json', JSON.stringify(doc(deny()))), { groupId: OPS.groupId, at: LISTED }); }, ops: ASK }, /\(conflict, document\)/u],
    'the evidence is about a user of the same name and another identifier': [{ userId: uid(8) }, /\(conflict, user identity\)/u],
    'the evidence does not know the identifier of the user': [{ userId: 'unknown' }, /unique identifier .* not known on both sides|does not describe/u],
  };
  it.each(Object.entries(gaps))('%s: neither a grant nor its absence is concluded', async (_name, [c, why]) => {
    for (const inline of [ASK, {}]) {
      const e = await ask({ ...c, inline });
      expect([e.classification.engineStatus, e.outcome]).toEqual(['unknown', 'UNKNOWN']);
      expect(sources(e)).toMatch(why);
      expect(e.classification.coverage.find((x) => x.policyClass === 'identity-group')?.completeness).toBe('incomplete');
    }
  });

  it.each(Object.entries(gaps))('%s: the verifier does not confirm a claim that says it is complete', async (_name, [c]) => {
    const input = suppliedByUser({ ...c, inline: ASK }, evaluator);
    // The claim of an engine that takes the evidence for complete, and lists what it knows.
    const role = await classifySuppliedRequest(suppliedByUser({ inline: ASK, groups: [], opsMembers: [], devMembers: [] }, evaluator));
    if (!role.ok) throw new Error('not classified');
    const said = role.value.classification;
    const mine = await classifySuppliedRequest(input);
    if (!mine.ok) throw new Error('not classified');
    const forged = { ...said, binding: mine.value.classification.binding };
    const v = await exposeClassification(forged, input);
    if (!v.ok) throw new Error(v.issues.join());
    expect(v.value.outcome).toBe('UNKNOWN');
    expect(v.value.verification.checks.filter((x) => x.status !== 'pass').map((x) => x.id)).toEqual(['policies']);
  });

  it('a known denial of a group holds for the engine, and is not confirmed', async () => {
    const e = await ask({ inline: ASK, ops: NO, managedListing: 'truncated' });
    expect(seen(e)).toEqual(['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
  });
  it('the denial of a group the user may be in does not', async () => {
    expect((await ask({ inline: ASK, dev: NO, devMembers: [{ arn: BOB, userId: BOB_ID }] })).classification.engineStatus).toBe('unknown');
  });

  it('tells a contradiction from a gap in the report', async () => {
    const of = async (c: GroupCase): Promise<unknown> => {
      const input = suppliedByUser(c, evaluator);
      const r = await classifySuppliedRequest(input);
      if (!r.ok) throw new Error('not classified');
      return requestUncertainty(r.value, input.snapshot).entries.find((x) => x.code === 'source-not-complete')?.class;
    };
    expect([await of({ devMembers: [{ arn: BOB, userId: BOB_ID }], inlineTruncated: true }), await of({ groupsTruncated: true })]).toEqual(['contradictory-observations', 'incomplete-evidence']);
  });
});

describe('the verifier reads the evidence itself', () => {
  type Edit = (e: GroupEvidence) => void;
  /** The own reading of the verifier, of evidence with one change the normalizer would not have let stand. */
  async function reading(c: GroupCase, edit: Edit, bytes?: Uint8Array) {
    const input = suppliedByUser(c, evaluator);
    const evidence = structuredClone(input.groupEvidence.evidence);
    edit(evidence);
    const who = input.snapshot.identities.find((i) => i.arn === BOB);
    if (who === undefined) throw new Error('no user');
    const r = await groupPolicies(evidence, new EvidenceView(input.snapshot), who, async (ref) => {
      const x = await input.store.read(ref);
      return bytes ?? (x.ok ? x.value : null);
    });
    return r.ok ? r.policies.length : r.reason;
  }
  const listOf = (e: GroupEvidence, arn: string) => {
    const m = e.memberships.find((x) => x.owner.arn === arn);
    if (m === undefined) throw new Error('no listing');
    return m;
  };
  const edits: Readonly<Record<string, readonly [Edit, string]>> = {
    'the group of the user does not list it': [(e) => { listOf(e, OPS.arn).members = []; }, 'the listings of the user and of a group contradict each other'],
    'another group lists the user': [(e) => { listOf(e, DEV.arn).members = listOf(e, OPS.arn).members; }, 'the listings of the user and of a group contradict each other'],
    'another group lists the user, in a listing that is not complete': [(e) => { Object.assign(listOf(e, DEV.arn), { members: listOf(e, OPS.arn).members, completeness: 'partial', state: 'partial' }); }, 'the listings of the user and of a group contradict each other'],
    'the listed group had another identifier': [(e) => { for (const u of e.userGroups) for (const g of u.groups) g.listedGroupId = gid(9); }, 'a listed group is another incarnation'],
    'the default version of a managed policy is not known': [(e) => { for (const i of e.policyInventories) for (const m of i.managed) m.defaultVersion.state = 'unknown'; }, 'a managed policy of a group, or its default version, is not established'],
    'a policy was found that its listing does not name': [(e) => { for (const i of e.policyInventories) for (const p of i.inline) p.listed = false; }, 'an inline policy of a group is not in its listing'],
    'the evidence is for another time': [(e) => { e.analysisAsOf = '2026-11-30T23:00:00Z'; }, 'the group evidence is of another time or scope'],
    'the evidence is for another account': [(e) => { e.scope.accountIds = ['222222222222']; }, 'the group evidence is of another time or scope'],
    'a conflict is recorded about the listing of the user': [(e) => { e.conflicts.push({ conflictId: 'x', predicate: 'user-groups-listing', subject: e.userGroups[0]?.inventoryId ?? '', values: [], resolution: 'unresolved' } as never); }, 'the evidence of the membership contradicts itself'],
    'a document has another canonical digest': [(e) => { for (const i of e.policyInventories) for (const p of i.inline) Object.assign(p.document.canonical ?? {}, { sha256: 'a'.repeat(64) }); }, 'the document of a group policy cannot be read'],
    'the evidence is of an earlier normalizer': [(e) => { e.component.version = '0.1.0'; }, 'the group evidence is of a version not read here'],
  };
  it.each(Object.entries(edits))('%s: no complete set', async (_name, [edit, why]) => {
    const c = { ops: ASK, managed: doc(allow()) };
    expect([await reading(c, () => undefined), await reading(c, edit)]).toEqual([2, why]);
  });
  it('a user who was described only after the listing may have joined a group later', async () => {
    // Without its identifier the listing may be about an earlier user of the same name.
    const described = (at: string): GroupCase => ({
      groups: [],
      opsMembers: [],
      devMembers: [],
      more: (w) => {
        for (const o of w.observations as { subject: { kind: string; user?: { userId: string } }; observedAt: string; collectedAt: string }[]) {
          if (o.subject.kind === 'user') o.observedAt = o.collectedAt = at;
          if (o.subject.kind === 'user-groups' && o.subject.user !== undefined) o.subject.user.userId = 'unknown';
        }
      },
    });
    const none = (): void => undefined;
    expect([await reading(described(DESCRIBED), none), await reading(described(LATER), none)]).toEqual([0, 'a group may have been created, or joined, after the listing']);
  });
  it('a document with other bytes than the evidence names is not read', async () => {
    const spaced = new TextEncoder().encode(` ${JSON.stringify(ASK.ask)}`);
    expect([await reading({ ops: ASK }, () => undefined), await reading({ ops: ASK }, () => undefined, spaced)]).toEqual([1, 'the document of a group policy cannot be read']);
  });
});

describe('two complete listings of the members of one group', () => {
  it('that differ about another user leave nothing confirmed', async () => {
    const [alice, id] = [U('alice'), uid(99)];
    const twice = (members: readonly { arn: string; userId: string }[]): GroupCase => ({
      ops: ASK,
      more: (w) => {
        w.user(alice, id, { at: DESCRIBED });
        w.members(OPS.arn, [{ arn: BOB, userId: BOB_ID }, ...members], { groupId: OPS.groupId, at: LATER });
      },
    });
    expect(seen(await ask(twice([])))).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(seen(await ask(twice([{ arn: alice, userId: id }])))).toEqual(['allowed-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
  });
});

describe('the snapshot and the group evidence', () => {
  const policy = { arn: ADMIN, doc: doc(allow()), version: 'v2' };
  const both = (change: Partial<typeof policy> & { readonly policyId?: string }, c: GroupCase = {}): GroupCase => ({ managed: doc(allow()), world: { managedPolicies: [{ ...policy, ...change }] }, ...c });
  it('agree about a managed policy, or say nothing of it', async () => {
    expect((await ask(both({}))).outcome).toBe('VALIDATED');
  });
  it.each([['default version', { version: 'v1' }], ['document', { doc: doc(deny()) }], ['unique identifier', { policyId: 'ANPAAAAAAAAAAAAAAAAA9' }]] as const)('disagree about its %s', async (_name, change) => {
    const input = suppliedByUser(both(change), evaluator);
    const r = await classifySuppliedRequest(input);
    if (!r.ok) throw new Error('not classified');
    const e = r.value;
    expect([e.classification.engineStatus, sources(e)]).toEqual(['unknown', expect.stringMatching(/\(conflict, managed policy\)/u)]);
    // The verifier finds the same without the engine: a claim of the agreeing world is not confirmed here.
    const good = await classifySuppliedRequest(suppliedByUser(both({}), evaluator));
    if (!good.ok) throw new Error('not classified');
    const v = await exposeClassification({ ...good.value.classification, binding: e.classification.binding }, input);
    expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((x) => x.status !== 'pass').map((x) => `${x.id} ${x.detail}`)]).toEqual(['UNKNOWN', ['policies groups: the snapshot and the group evidence disagree about a managed policy']]);
  });

  it('a policy that the snapshot did not find gives the engine nothing', async () => {
    const b = buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], principals: [{ arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }], managedPolicies: [policy] });
    const read = b.observations.find((o) => (o['subject'] as { kind: string }).kind === 'managed-policy');
    Object.assign(read ?? {}, { transport: { outcome: 'not-found', code: 'NoSuchEntity' }, content: null });
    const named = JSON.stringify(b.observations);
    const m1 = m1World(b.observations, Object.fromEntries(Object.entries(b.files).filter(([k]) => named.includes(k))), b.config);
    const { groupEvidence, ...input } = suppliedByUser({ managed: doc(allow()) }, evaluator);
    const r = await classifySuppliedRequest({ ...input, snapshot: m1.snapshot, groupEvidence: joined(m1, groupWorld({ managed: doc(allow()) })) });
    expect(r.ok ? [groupEvidence.evidence.schema, r.value.classification.engineStatus, r.value.outcome] : r.issues).toEqual(['stratovigil.group-evidence/v0.2', 'unknown', 'UNKNOWN']);
  });

  it('a snapshot that contradicts itself about the policy agrees with nothing', async () => {
    for (const second of [{ doc: doc(deny()) }, { version: 'v1' }]) {
      const e = await ask(both({}, { world: { managedPolicies: [policy, { ...policy, ...second }] } }));
      expect([e.classification.engineStatus, e.outcome, sources(e)]).toEqual(['unknown', 'UNKNOWN', expect.stringMatching(/disagree about (policy\.document|iam\.defaultVersionId) \(conflict, managed policy\)/u)]);
    }
  });
});

describe('what is supplied', () => {
  const PROFILE = fragmentProfileDigest(fragmentProfile());
  it('a user without group evidence stays unknown', async () => {
    const { groupEvidence, ...input } = suppliedByUser({ inline: ASK }, evaluator);
    const r = await classifySuppliedRequest(input);
    expect(r.ok && [r.value.outcome, r.value.classification.binding.groupEvidenceDigest, groupEvidence.evidence.schema]).toEqual(['UNKNOWN', null, 'stratovigil.group-evidence/v0.2']);
  });
  it('the evidence of another world is an input error, not an unknown', async () => {
    const input = suppliedByUser({ ops: ASK }, evaluator);
    const other = suppliedByUser({ ops: NO }, evaluator).groupEvidence;
    const elsewhere = suppliedByUser({ ops: ASK, inline: ASK }, evaluator).groupEvidence;
    for (const [groupEvidence, why] of [
      [{ evidence: other.evidence, output: input.groupEvidence.output }, /not made from this group evidence/u],
      [elsewhere, /not made from this snapshot/u],
      [{ evidence: input.groupEvidence.evidence, output: {} }, /does not follow its contract/u],
      [{ evidence: null, output: input.groupEvidence.output }, /not made from this group evidence/u],
    ] as const) {
      const r = await classifySuppliedRequest({ ...input, groupEvidence });
      expect(r.ok ? 'classified' : r.issues[0]).toMatch(why);
    }
  });
  it('sources prepared for one snapshot are not used with another', async () => {
    const [a, b] = [suppliedByUser({ ops: ASK }, evaluator), suppliedByUser({ ops: ASK, inline: ASK }, evaluator)];
    const groups = prepareGroupSources(a.groupEvidence, a.snapshot);
    if (!groups.ok) throw new Error('not prepared');
    expect(await classifyRequest({ ...b, groups: groups.value })).toEqual({ ok: false, issues: ['groups: joined to another snapshot'] });
  });
  it('evidence replaced, taken away or added after the classification is refused', async () => {
    const input = suppliedByUser({ ops: ASK }, evaluator);
    const r = await classifySuppliedRequest(input);
    if (!r.ok) throw new Error('not classified');
    const read = async (ref: Parameters<typeof input.store.read>[0]): Promise<Uint8Array | null> => {
      const x = await input.store.read(ref);
      return x.ok ? x.value : null;
    };
    const verify = async (classification: unknown, groupEvidence: unknown): Promise<unknown> => {
      const v = await verifyRequestClassification({ ...input, classification, groupEvidence, profileDigest: PROFILE, read });
      return [v.status, v.outcome, v.checks.filter((c) => c.status !== 'pass').map((c) => c.id)];
    };
    const { classification } = r.value;
    expect(await verify(classification, input.groupEvidence.evidence)).toEqual(['VERIFIED', 'VALIDATED', []]);
    expect(await verify(classification, suppliedByUser({ ops: { ...ASK, ...NO } }, evaluator).groupEvidence.evidence)).toEqual(['FAILED', 'UNKNOWN', ['binding:groups']]);
    expect(await verify(classification, null)).toEqual(['FAILED', 'UNKNOWN', ['binding:groups']]);
    const without = { ...classification, binding: { ...classification.binding, groupEvidenceDigest: null } };
    expect(await verify(without, input.groupEvidence.evidence)).toEqual(['FAILED', 'UNKNOWN', ['binding:groups']]);
    expect(await verify(without, undefined)).toEqual(['INCONCLUSIVE', 'UNKNOWN', ['policies']]);
  });
  it('a group policy the claim leaves out, or adds, is found', async () => {
    const input = suppliedByUser({ ops: ASK, dev: NO }, evaluator);
    const r = await classifySuppliedRequest(input);
    const wrong = await classifySuppliedRequest(suppliedByUser({}, evaluator));
    if (!r.ok || !wrong.ok) throw new Error('not classified');
    const v = await exposeClassification({ ...wrong.value.classification, binding: r.value.classification.binding }, input);
    expect(v.ok && [v.value.verification.verificationStatus, v.value.outcome]).toEqual(['FAILED', 'UNKNOWN']);
  });
  it('a claim is not verified with evidence and an adapter output that do not belong together', async () => {
    const input = suppliedByUser({ ops: ASK }, evaluator);
    const r = await classifySuppliedRequest(input);
    if (!r.ok) throw new Error('not classified');
    const other = suppliedByUser({ dev: ASK }, evaluator);
    const v = await exposeClassification(r.value.classification, { ...input, groupEvidence: { evidence: input.groupEvidence.evidence, output: other.groupEvidence.output } });
    expect(v.ok ? '' : v.issues[0]).toMatch(/^groups: the adapter output was not made from this /u);
  });
  it('a document that is no longer in the store gives no conclusion', async () => {
    const input = suppliedByUser({ ops: ASK }, evaluator);
    const r = await classifySuppliedRequest(input);
    if (!r.ok) throw new Error('not classified');
    const v = await verifyRequestClassification({ ...input, classification: r.value.classification, groupEvidence: input.groupEvidence.evidence, profileDigest: PROFILE, read: () => Promise.resolve(null) });
    expect([v.status, v.outcome]).toEqual(['INCONCLUSIVE', 'UNKNOWN']);
  });
  it('a role has no groups: the evidence changes nothing for it', async () => {
    const role = { arn: CALLER, type: 'role', trust: doc(trusts()), inline: ASK, boundary: null } as const;
    const user = { arn: BOB, type: 'user', uniqueId: BOB_ID, boundary: null } as const;
    const target = { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null } as const;
    const e = await ask({ ops: NO, spec: { principalArn: CALLER }, world: { principals: [role, user, target] } });
    expect([e.outcome, e.classification.coverage.find((c) => c.policyClass === 'identity-group')?.applicability]).toEqual(['VALIDATED', 'not-applicable']);
    const plain = await classifySuppliedRequest(supplied({}, evaluator));
    expect(plain.ok && plain.value.outcome).toBe('VALIDATED');
  });
  it('a declaration that contradicts the name of the user gives no conclusion', async () => {
    const e = await ask({ ops: ASK, spec: { declaredContext: [assumed('aws:username', 'alice')] } });
    expect(e.outcome).toBe('UNKNOWN');
  });
});

describe('a history that begins with a user', () => {
  const ID = 'AIDAEXAMPLEEXAMPLE01';
  async function walk(c: HistoryCase) {
    const input = historyCase(c, evaluator);
    const r = await classifyHistory(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    const verify = (classification: unknown, groupEvidence: unknown = input.groupEvidence) => verifyHistoryClassification({ ...input, groupEvidence, classification, profileDigest: fragmentProfileDigest(fragmentProfile()), read: async (ref) => { const x = await input.store.read(ref); return x.ok ? x.value : null; } });
    const v = await verify(r.value);
    return { claim: r.value, evidence: input.groupEvidence, verify, brief: [r.value.engineStatus, r.value.decidedBy, v.status, v.outcome, v.dependsOn] };
  }
  const groups = (c: GroupCase) => groupsOf(c, ID);

  it('has an outcome of its own when the groups of the user are known', async () => {
    expect((await walk({ groups: groups({}) })).brief).toEqual(['allowed-at-every-position', null, 'VERIFIED', 'VALIDATED', null]);
    expect((await walk({ groups: groups({ ops: NO }) })).brief).toEqual(['denied-at-a-position', 's1', 'VERIFIED', 'REJECTED', null]);
    expect((await walk({ groups: groups({ ops: { no: doc(deny(undefined, { Resource: TARGET })) } }) })).brief).toEqual(['allowed-at-every-position', null, 'VERIFIED', 'VALIDATED', null]);
    const network = { s2: { declaredContext: [environment('aws:SourceIp', 'network')] } };
    const inside = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
    expect((await walk({ groups: groups({}), inline: { ask: doc(allow(inside)) }, trust: doc(trusts(inside)), requests: network })).brief).toEqual(['depends-on-context', 's2', 'VERIFIED', 'CONDITIONAL', 'aws:sourceip']);
    // The session writes a denial of its next step; the groups of the user do not matter to it.
    expect((await walk({ groups: groups({}), changes: [{ op: 'put', name: 'stop', document: doc(deny()) }] })).claim.decidedBy).toBe('s2');
  });

  it('is not classified with groups prepared for another snapshot', async () => {
    const groups = groupsOf({}, ID);
    const [a, b] = [historyCase({ groups }, evaluator), historyCase({ groups, inline: { ask: doc(allow()), more: doc(allow()) } }, evaluator)];
    expect(await classifyHistory({ ...a, groups: b.groups })).toEqual({ ok: false, issues: ['groups: joined to another snapshot'] });
  });

  it('stays unknown without the evidence, with a gap in it, or for another user of the same name', async () => {
    for (const c of [{}, { groups: groups({ inlineTruncated: true }) }, { groups: groups({ groups: null }) }, { groups: groupsOf({}, BOB_ID) }]) expect((await walk(c)).brief).toEqual(['unknown', null, 'VERIFIED', 'UNKNOWN', null]);
  });

  it('is not verified with other group evidence, or without it', async () => {
    const [a, b] = [await walk({ groups: groups({}) }), await walk({ groups: groups({ ops: NO }) })];
    for (const v of [await a.verify(a.claim, null), await a.verify(a.claim, b.evidence), await a.verify({ ...a.claim, binding: { ...a.claim.binding, groupEvidenceDigest: null } }, null)]) {
      expect([v.status, v.outcome, v.checks.filter((x) => x.status === 'fail').map((x) => x.id)]).toEqual(['FAILED', 'UNKNOWN', ['binding:groups']]);
    }
  });
});

it('no operation of the catalogue writes a membership or a policy of a group, or a managed policy itself', () => {
  expect([...new Set(OPERATION_CATALOG.map((o) => o.target))].sort()).toEqual(['role', 'user']);
  expect([...new Set(OPERATION_CATALOG.map((o) => o.slotClass))].sort()).toEqual(['identity-inline', 'identity-managed-attachment', 'permissions-boundary']);
});
