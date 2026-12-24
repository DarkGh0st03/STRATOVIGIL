// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The permissions boundary and the managed policies of the caller in a
 * request (M4c): the boundary filters and never grants, an explicit denial in
 * it denies, and in one account it does not limit what the trust policy
 * grants to the caller itself. The table of combinations is compared with an
 * oracle written from the documentation, which asks no evaluator. Synthetic
 * evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type ExposedClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { EvaluatorObservation } from '../../src/domain/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { MEMBER, MEMBER2, type ManagedPolicySpec, type PrincipalSpec } from '../validation/world.js';
import { P, pid, type World as GroupWorld } from '../evidence/group-world.js';
import { ADMIN, BOB, BOB_ID, LISTED, OPS, groupsOf, suppliedByUser, type GroupCase } from './group-request-world.js';
import { CHANGES_ITSELF, historyCase, type Change } from './history-classification-world.js';
import { classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyRequestClassification } from '../../src/verification/index.js';
import { CALLER, SESSION, TARGET, allow, asSession, deny, doc, environment, inOrganization, supplied, trusts, type Case } from './request-world.js';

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

const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const EXTRA = `arn:aws:iam::${MEMBER}:policy/extra`;
const OTHER = allow(undefined, { Action: 'sts:TagSession', Resource: '*' });
const SERVICE = doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' });
const names = (AWS: string | string[]): object => doc({ Effect: 'Allow', Principal: { AWS }, Action: 'sts:AssumeRole' });

interface Setting {
  readonly caller?: Partial<PrincipalSpec>;
  readonly trust?: object;
  readonly policies?: readonly ManagedPolicySpec[];
  readonly session?: boolean;
  readonly more?: Case;
}
/** The caller with a boundary (`limit`), and the documents of the managed policies. */
function setting(s: Setting): Case {
  const asked = s.session === true ? asSession() : {};
  const principals: PrincipalSpec[] = [
    { arn: CALLER, type: 'role', trust: SERVICE, inline: { ask: doc(allow()) }, boundary: LIMIT, ...s.caller },
    { arn: TARGET, type: 'role', trust: s.trust ?? doc(trusts()), boundary: null },
  ];
  return { ...s.more, ...asked, spec: { ...asked.spec, ...s.more?.spec }, world: { ...asked.world, principals, managedPolicies: s.policies ?? [], ...s.more?.world } };
}
const limit = (...statements: object[]): ManagedPolicySpec => ({ arn: LIMIT, doc: doc(...statements) });
async function exposed(input: SuppliedRequestInput): Promise<ExposedClassification> {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const ask = (s: Setting): Promise<ExposedClassification> => exposed(supplied(setting(s), evaluator));
const seen = (e: ExposedClassification): unknown => [e.classification.engineStatus, e.verification.verificationStatus, e.outcome];
const VALIDATED = ['allowed-in-every-region', 'VERIFIED', 'VALIDATED'];
const REJECTED = ['denied-in-every-region', 'VERIFIED', 'REJECTED'];
const CONDITIONAL = ['depends-on-context', 'VERIFIED', 'CONDITIONAL'];
const covered = (e: ExposedClassification): unknown => e.classification.coverage.find((c) => c.policyClass === 'permissions-boundary');

describe('every combination agrees with the documented rules', () => {
  const identities = { none: {}, allow: { ask: doc(allow()) }, deny: { ask: doc(allow()), no: doc(deny()) } } as const;
  const boundaries = { absent: null, allows: [allow()], silent: [OTHER], denies: [allow(undefined, { Action: '*', Resource: '*' }), deny()] } as const;
  const trusted = { account: `arn:aws:iam::${MEMBER}:root`, role: CALLER, session: SESSION, everyone: '*', both: [CALLER, `arn:aws:iam::${MEMBER}:root`] } as const;
  type I = keyof typeof identities;
  type B = keyof typeof boundaries;
  type T = keyof typeof trusted;

  /** From the documentation alone: IAM-EL and IAM-BND, for one account and for two. */
  function expected(i: I, b: B, t: T, session: boolean, same: boolean): 'VALIDATED' | 'REJECTED' {
    if (i === 'deny' || b === 'denies') return 'REJECTED';
    const within = b !== 'silent';
    // A role that asks is not one of its sessions.
    if (t === 'session' && !session) return 'REJECTED';
    if (!same) return i === 'allow' && within ? 'VALIDATED' : 'REJECTED';
    if (t === 'session' || t === 'everyone') return 'VALIDATED';
    return within && (t !== 'account' || i === 'allow') ? 'VALIDATED' : 'REJECTED';
  }

  it.each([['a role', false, true], ['a session', true, true], ['a role of another account', false, false], ['a session of another account', true, false]] as const)('%s', async (_name, session, same) => {
    const there = `arn:aws:iam::${MEMBER2}:role/target`;
    const wrong: unknown[] = [];
    let count = 0;
    for (const i of Object.keys(identities) as I[]) {
      for (const b of Object.keys(boundaries) as B[]) {
        for (const t of Object.keys(trusted) as T[]) {
          const statements = boundaries[b];
          // In another account the target has another ARN, and the policies name it.
          const at = (x: object): object => (same ? x : (JSON.parse(JSON.stringify(x).replaceAll(TARGET, there)) as object));
          const caller: PrincipalSpec = { arn: CALLER, type: 'role', trust: SERVICE, inline: Object.fromEntries(Object.entries(identities[i]).map(([k, d]) => [k, at(d)])), boundary: statements === null ? null : LIMIT };
          const c = setting({ session, more: { world: { accounts: [MEMBER, MEMBER2].map((id) => ({ id, membership: 'not-member' as const })), principals: [caller, { arn: same ? TARGET : there, type: 'role', trust: names(trusted[t] as string | string[]), boundary: null }], managedPolicies: statements === null ? [] : [{ arn: LIMIT, doc: at(doc(...statements)) }] }, spec: same ? {} : { resourceArn: there, resourceAccountId: MEMBER2 } } });
          const e = await exposed(supplied(c, evaluator));
          count += 1;
          const want = expected(i, b, t, session, same);
          if (e.outcome !== want || e.verification.verificationStatus !== 'VERIFIED') wrong.push([i, b, t, want, ...(seen(e) as unknown[]), ...e.verification.checks.filter((x) => x.status !== 'pass').map((x) => `${x.id} ${x.detail}`)]);
        }
      }
    }
    expect([count, wrong]).toEqual([60, []]);
  });
});

describe('a boundary that is set', () => {
  it('is a source of the classification, and its statement is named', async () => {
    const yes = await ask({ policies: [limit(allow())] });
    expect([seen(yes), covered(yes)]).toEqual([VALIDATED, { policyClass: 'permissions-boundary', applicability: 'applicable', completeness: 'complete' }]);
    const no = await ask({ policies: [limit(allow(), deny())] });
    const [cell] = no.classification.cells;
    expect([seen(no), cell?.basis, cell?.decisive.map((d) => [no.classification.policies[d.policy]?.policyClass, d.statement])]).toEqual([REJECTED, 'explicit-deny', [['permissions-boundary', 1]]]);
    const silent = await ask({ policies: [limit(OTHER)] });
    expect([seen(silent), silent.classification.cells[0]?.basis]).toEqual([REJECTED, 'complete-grant-sources']);
  });
  it('that is evidenced absent does not apply', async () => {
    const e = await ask({ caller: { boundary: null } });
    expect([seen(e), covered(e)]).toEqual([VALIDATED, { policyClass: 'permissions-boundary', applicability: 'not-applicable', completeness: 'not-applicable' }]);
  });
  it('may depend on the context, as every policy may', async () => {
    const inside = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
    const spec = { declaredContext: [environment('aws:SourceIp', 'network')] };
    for (const statements of [[allow(inside)], [allow(), deny(inside)]]) {
      const e = await ask({ policies: [limit(...statements)], more: { spec } });
      expect([seen(e), e.dependsOn]).toEqual([CONDITIONAL, 'aws:sourceip']);
    }
    // The condition does not matter where the trust policy grants to the caller itself.
    const e = await ask({ policies: [limit(allow(inside))], trust: names('*'), more: { spec } });
    expect(seen(e)).toEqual(VALIDATED);
  });
  it('and the policies of the organisation have to allow, each of them', async () => {
    const world = (scp: object): Case => ({ world: { ...inOrganization({ 'p-limit000': doc(scp) }) } });
    expect(seen(await ask({ policies: [limit(allow())], more: world(deny()) }))).toEqual(REJECTED);
    expect(seen(await ask({ policies: [limit(OTHER)], more: world(deny(undefined, { Action: 's3:*' })) }))).toEqual(REJECTED);
    expect(seen(await ask({ policies: [limit(allow())], more: world(deny(undefined, { Action: 's3:*' })) }))).toEqual(VALIDATED);
  });
});

/** What is not known of the boundary or of a managed policy leaves everything open. */
const GAPS: Readonly<Record<string, Setting>> = {
  'the boundary was not collected': { caller: { boundary: undefined } as unknown as Partial<PrincipalSpec> },
  'the policy of the boundary is not in the evidence': {},
  'the document of the boundary was not collected': { policies: [{ arn: LIMIT, doc: null }] },
  'the default version of the boundary is not known': { policies: [{ ...limit(allow()), version: 'unknown' }] },
  'two observations of the boundary disagree about its document': { policies: [limit(allow()), limit(deny())] },
  'two observations of the boundary disagree about its default version': { policies: [limit(allow()), { ...limit(allow()), version: 'v2' }] },
  'an attached policy is not in the evidence': { caller: { boundary: null, managed: [EXTRA] } },
  'the document of an attached policy was not collected': { caller: { boundary: null, managed: [EXTRA] }, policies: [{ arn: EXTRA, doc: null }] },
  'the default version of an attached policy is not known': { caller: { boundary: null, managed: [EXTRA] }, policies: [{ arn: EXTRA, doc: doc(allow()), version: 'unknown' }] },
  'the attached policies are not all listed': { caller: { boundary: null, managed: [EXTRA], listings: 'truncated' }, policies: [{ arn: EXTRA, doc: doc(allow()) }] },
};
describe('evidence that is not complete', () => {
  it.each(Object.entries(GAPS))('%s: nothing is concluded, and no claim is confirmed', async (_name, s) => {
    for (const session of [false, true]) {
      const input = supplied(setting({ ...s, session }), evaluator);
      const e = await exposed(input);
      expect([e.classification.engineStatus, e.outcome]).toEqual(['unknown', 'UNKNOWN']);
      // The claim of an engine that takes the caller for one without a boundary.
      const said = await exposed(supplied(setting({ caller: { boundary: null }, session }), evaluator));
      expect(said.outcome).toBe('VALIDATED');
      const v = await exposeClassification({ ...said.classification, binding: e.classification.binding }, input);
      expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => [c.id, c.status])]).toEqual(['UNKNOWN', [['policies', 'inconclusive']]]);
    }
  });
  it('a listing of the attached policies that is not complete, alone, leaves the request open', async () => {
    const input = supplied(setting({ caller: { boundary: null, managed: [EXTRA] }, policies: [{ arn: EXTRA, doc: doc(OTHER) }] }), evaluator);
    const good = await exposed(input);
    const listings = input.snapshot.listings.map((l) => (l.slotClass === 'identity-managed-attachment' && l.items.length > 0 ? { ...l, completeness: 'incomplete' as const } : l));
    const other = { ...input, snapshot: { ...input.snapshot, listings } };
    const e = await exposed(other);
    expect([seen(good), e.classification.engineStatus, e.outcome]).toEqual([VALIDATED, 'unknown', 'UNKNOWN']);
    const v = await exposeClassification({ ...good.classification, binding: e.classification.binding }, other);
    expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.id)]).toEqual(['UNKNOWN', ['policies']]);
  });
  it('a rejected document is an input error, and is not verified either', async () => {
    const input = supplied(setting({ policies: [{ arn: LIMIT, doc: '{"Version":"2012-10-17","Version":"2012-10-17","Statement":[]}' }] }), evaluator);
    const r = await classifySuppliedRequest(input);
    expect(r.ok ? r.value.outcome : 'UNKNOWN').toBe('UNKNOWN');
  });
  it('a claim that leaves the boundary out, or says it is absent, is not verified', async () => {
    const input = supplied(setting({ policies: [limit(OTHER)] }), evaluator);
    const mine = await exposed(input);
    const said = await exposed(supplied(setting({ caller: { boundary: null } }), evaluator));
    const v = await exposeClassification({ ...said.classification, binding: mine.classification.binding }, input);
    expect(v.ok && [v.value.verification.verificationStatus, v.value.outcome]).toEqual(['FAILED', 'UNKNOWN']);
    const w = await exposeClassification({ ...mine.classification, coverage: said.classification.coverage }, input);
    expect(w.ok && [w.value.verification.verificationStatus, w.value.verification.checks.filter((c) => c.status === 'fail').map((c) => c.id)]).toEqual(['FAILED', ['coverage']]);
  });
});

describe('evidence that the verifier reads for itself', () => {
  type Snapshot = SuppliedRequestInput['snapshot'];
  type Slot = Snapshot['policySlots'][number];
  const callerOf = (s: Snapshot): string | undefined => s.identities.find((i) => i.arn === CALLER)?.identityId;
  const slot = (slotClass: Slot['slotClass'], change: (x: Slot) => Slot) => (s: Snapshot): Snapshot => ({ ...s, policySlots: s.policySlots.map((x) => (x.owner === callerOf(s) && x.slotClass === slotClass ? change(x) : x)) });
  /** A claim that is VERIFIED with the evidence as it is, checked with the evidence changed. */
  async function checked(s: Setting, change: (s: Snapshot) => Snapshot, unreadable?: string): Promise<unknown> {
    const input = supplied(setting(s), evaluator);
    const good = await exposed(input);
    expect(good.verification.verificationStatus).toBe('VERIFIED');
    const { store } = input;
    const other: SuppliedRequestInput = {
      ...input,
      snapshot: change(input.snapshot),
      ...(unreadable === undefined ? {} : { store: Object.create(store, { read: { value: async (ref: { sha256: string }) => (ref.sha256 === unreadable ? { ok: false, error: { code: 'missing', message: 'gone' } } : store.read(ref as Parameters<typeof store.read>[0])) } }) as typeof store }),
    };
    const { classification } = await exposed(other);
    const v = await exposeClassification({ ...good.classification, binding: classification.binding }, other);
    if (!v.ok) throw new Error('not checked');
    return [v.value.verification.verificationStatus, v.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)];
  }
  const BOUND: Setting = { policies: [limit(allow())] };
  const ATTACHED: Setting = { caller: { inline: {}, boundary: null, managed: [EXTRA] }, policies: [{ arn: EXTRA, doc: doc(allow()) }] };
  const past = (x: Slot): Slot => ({ ...x, applicability: { ...x.applicability, state: 'historical' } });

  it.each(['unknown', 'present-content-unknown'] as const)('a boundary or an attachment that is %s', async (status) => {
    expect(await checked(BOUND, slot('permissions-boundary', (x) => ({ ...x, status })))).toEqual(['INCONCLUSIVE', [`permissions boundary of the caller not currently established (${status})`]]);
    if (status === 'unknown') expect(await checked(ATTACHED, slot('identity-managed-attachment', (x) => ({ ...x, status })))).toEqual(['INCONCLUSIVE', [`managed policy attachment not currently established (${status})`]]);
  });
  it('a boundary or an attachment that was, and is not known to be', async () => {
    expect(await checked(BOUND, slot('permissions-boundary', past))).toEqual(['INCONCLUSIVE', ['permissions boundary of the caller not currently established (unknown)']]);
    expect(await checked(ATTACHED, slot('identity-managed-attachment', past))).toEqual(['INCONCLUSIVE', ['managed policy attachment not currently established (unknown)']]);
  });
  it('an attachment that names two policies', async () => {
    const two = slot('identity-managed-attachment', (x) => ({ ...x, content: { state: 'attached-policy', target: { by: 'policy-arn', policyArn: LIMIT } } }));
    expect(await checked(ATTACHED, two)).toEqual(['INCONCLUSIVE', ['a managed policy attachment names two policies']]);
  });
  it.each(['v0', '1', 'latest', 'v123456'])('a default version that is called %s', async (value) => {
    const change = (s: Snapshot): Snapshot => ({ ...s, effective: s.effective.map((e) => (e.predicate === 'iam.defaultVersionId' && e.value.state === 'present' ? { ...e, value: { ...e.value, value } } : e)) });
    expect(await checked(BOUND, change)).toEqual(['INCONCLUSIVE', [`managed policy ${LIMIT}: its default version is not established`]]);
  });
  it('an attached policy that is listed and not described, and a document that no observation has', async () => {
    const none = (s: Snapshot): Snapshot => ({ ...s, policySlots: s.policySlots.filter((x) => x.slotClass !== 'identity-managed-attachment') });
    expect(await checked(ATTACHED, none)).toEqual(['INCONCLUSIVE', ['identity-managed-attachment listing item without a slot']]);
    const other = (s: Snapshot): Snapshot => ({ ...s, effective: s.effective.map((e) => (e.predicate === 'policy.document' && e.value.state === 'present' ? { ...e, value: { ...e.value, value: `sha256:${'0'.repeat(64)}` } } : e)) });
    expect(await checked(BOUND, other)).toEqual(['INCONCLUSIVE', [`managed policy ${LIMIT}: its document is not an accepted one`]]);
  });
  it('a trust policy whose principal is no text, which the grammar refuses before', async () => {
    const bytes = canonicalBytes(doc(trusts(), { Effect: 'Deny', Principal: { AWS: [7] }, Action: 'sts:AssumeRole' }));
    if (!bytes.ok) throw new Error(bytes.error);
    const canonical = { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength } as const;
    const input = supplied(setting(BOUND), evaluator);
    const good = await exposed(input);
    const target = input.snapshot.identities.find((i) => i.arn === TARGET)?.identityId;
    const policySlots = input.snapshot.policySlots.map((x) => (x.owner === target && x.slotClass === 'trust-policy' && x.content.state === 'document' && x.content.document.state === 'accepted' ? { ...x, content: { ...x.content, document: { ...x.content.document, canonical } } } : x));
    const { store } = input;
    const snapshot = { ...input.snapshot, policySlots };
    const digest = canonicalDigest(snapshot);
    const claim = { ...good.classification, binding: { ...good.classification.binding, snapshotDigest: digest.ok ? digest.value : '' } };
    const v = await verifyRequestClassification({ classification: claim, spec: input.spec, domains: input.domains, snapshot, profileDigest: fragmentProfileDigest(fragmentProfile()), evaluator, read: async (ref) => {
      if (ref.sha256 === canonical.sha256) return bytes.value;
      const r = await store.read(ref);
      return r.ok ? r.value : null;
    } });
    expect([v.status, v.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)]).toEqual(['INCONCLUSIVE', ['the trust policy names a principal in a form that is not read']]);
  });
  it('a document that cannot be read is not an empty one', async () => {
    // Not the document of the caller's own policy, which is stored once.
    const bound: Setting = { policies: [limit(allow(), OTHER)] };
    const input = supplied(setting(bound), evaluator);
    const digest = (await exposed(input)).classification.policies.find((p) => p.policyClass === 'permissions-boundary')?.sha256;
    expect(digest).toMatch(/^[0-9a-f]{64}$/u);
    expect(await checked(bound, (s) => s, digest)).toEqual(['INCONCLUSIVE', [`managed policy ${LIMIT}: its document is not readable`]]);
  });
});

describe('managed policies attached to the caller', () => {
  it('grant and deny as its inline policies do', async () => {
    const attached = (...statements: object[]): Setting => ({ caller: { inline: {}, boundary: null, managed: [EXTRA] }, policies: [{ arn: EXTRA, doc: doc(...statements) }] });
    expect(seen(await ask(attached(allow())))).toEqual(VALIDATED);
    expect(seen(await ask(attached(OTHER)))).toEqual(REJECTED);
    expect(seen(await ask({ ...attached(deny()), caller: { boundary: null, managed: [EXTRA] } }))).toEqual(REJECTED);
    expect(seen(await ask({ caller: { inline: {}, managed: [EXTRA] }, policies: [{ arn: EXTRA, doc: doc(allow()) }, limit(OTHER)] }))).toEqual(REJECTED);
  });
  it('one policy may be attached and be the boundary', async () => {
    expect(seen(await ask({ caller: { inline: {}, managed: [LIMIT] }, policies: [limit(allow())] }))).toEqual(VALIDATED);
  });
});

describe('the verifier does not rest on the evaluator for the boundary', () => {
  /** The evaluator allows, and names what it did not find in the boundary or left it out. */
  const lying = (change: (o: Extract<EvaluatorObservation, { kind: 'evaluated' }>) => EvaluatorObservation): Evaluator => ({
    dispose: () => Promise.resolve(),
    evaluate: async (call) => {
      const run = await evaluator.evaluate({ ...call, policies: { ...call.policies, permissionsBoundary: [] } });
      return run.observation.kind === 'evaluated' ? { ...run, observation: change(run.observation) } : run;
    },
  });
  it.each([
    ['the account', names(`arn:aws:iam::${MEMBER}:root`), false],
    ['the role', names(CALLER), false],
    ['another session of the role', names([`${SESSION}2`, `arn:aws:iam::${MEMBER}:root`]), false],
    ['the session', names(SESSION), true],
    ['the session, among others', names([CALLER, SESSION]), true],
    ['everyone', doc({ Effect: 'Allow', Principal: '*', Action: 'sts:AssumeRole' }), true],
    ['the session, in the second statement', doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }, { Effect: 'Allow', Principal: { AWS: SESSION }, Action: 'sts:AssumeRole' }), true],
  ] as const)('an Allow past a silent boundary needs a trust policy that names the caller: %s', async (_name, trust, passes) => {
    const c = setting({ session: true, trust, policies: [limit(OTHER)] });
    // Both sides are told that nothing limits the caller.
    const e = await exposed({ ...supplied(c, evaluator), evaluator: lying((o) => o) });
    expect([e.classification.engineStatus, e.outcome]).toEqual(['allowed-in-every-region', passes ? 'VALIDATED' : 'UNKNOWN']);
    if (!passes) expect(e.verification.checks.filter((x) => x.status !== 'pass').map((x) => [x.id, x.status, x.detail])).toEqual([['cell:0', 'inconclusive', 'nothing the evaluator names allows within the boundary of the caller']]);
  });
  it('nor does a statement that names the session and is not the one that grants', async () => {
    const trust = doc({ Effect: 'Allow', Principal: { AWS: SESSION }, Action: 'sts:TagSession' }, { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'sts:AssumeRole' });
    const e = await exposed({ ...supplied(setting({ session: true, trust, policies: [limit(OTHER)] }), evaluator), evaluator: lying((o) => o) });
    expect([e.classification.engineStatus, e.outcome]).toEqual(['allowed-in-every-region', 'UNKNOWN']);
  });
  it('nor does one that names the role pass it when the role itself is the caller', async () => {
    const e = await exposed({ ...supplied(setting({ trust: names(CALLER), policies: [limit(OTHER)] }), evaluator), evaluator: lying((o) => o) });
    expect([e.classification.engineStatus, e.outcome]).toEqual(['allowed-in-every-region', 'UNKNOWN']);
  });
  it('in another account nothing passes it', async () => {
    const there = `arn:aws:iam::${MEMBER2}:role/target`;
    const caller: PrincipalSpec = { arn: CALLER, type: 'role', trust: SERVICE, inline: { ask: doc(allow(undefined, { Resource: there })) }, boundary: LIMIT };
    const c = setting({ session: true, more: { world: { accounts: [MEMBER, MEMBER2].map((id) => ({ id, membership: 'not-member' as const })), principals: [caller, { arn: there, type: 'role', trust: names(SESSION), boundary: null }], managedPolicies: [limit(OTHER)] }, spec: { resourceArn: there, resourceAccountId: MEMBER2 } } });
    const e = await exposed({ ...supplied(c, evaluator), evaluator: lying((o) => o) });
    expect([e.classification.engineStatus, e.outcome]).toEqual(['allowed-in-every-region', 'UNKNOWN']);
  });
});

describe('a user with a boundary', () => {
  const user = (c: GroupCase, boundary: string | null, trust: object, managed: readonly string[] = [], policies: readonly ManagedPolicySpec[] = []): GroupCase => ({
    ...c,
    world: { principals: [{ arn: BOB, type: 'user', uniqueId: BOB_ID, inline: c.inline ?? {}, managed, boundary }, { arn: TARGET, type: 'role', trust, boundary: null }], managedPolicies: policies },
  });
  const run = (c: GroupCase): Promise<ExposedClassification> => exposed(suppliedByUser(c, evaluator));
  const ASK = { ask: doc(allow()) };
  it('is limited in what its own policies and those of its groups grant', async () => {
    for (const c of [{ inline: ASK }, { ops: ASK }]) {
      expect(seen(await run(user(c, LIMIT, doc(trusts()), [], [limit(OTHER)])))).toEqual(REJECTED);
      expect(seen(await run(user(c, LIMIT, doc(trusts()), [], [limit(allow())])))).toEqual(VALIDATED);
    }
  });
  it('is not limited in what a trust policy grants to it by name', async () => {
    expect(seen(await run(user({}, LIMIT, names(BOB), [], [limit(OTHER)])))).toEqual(VALIDATED);
    expect(seen(await run(user({}, LIMIT, names(BOB), [], [limit(allow(), deny())])))).toEqual(REJECTED);
  });

  it.each([
    ['the document', { doc: doc(deny()) }],
    ['the default version', { version: 'v1' }],
    ['the unique identifier', { policyId: 'ANPAAAAAAAAAAAAAAAAA9' }],
  ] as const)('the group evidence may speak of the same policy, and disagree about %s', async (_name, change) => {
    // The policy is attached to a group the user is not in, and to the user, or is its boundary.
    const known = { arn: ADMIN, doc: doc(allow()), version: 'v2' };
    const other: GroupCase = { inline: ASK, managed: doc(allow()), groups: [], opsMembers: [], devMembers: [] };
    for (const [boundary, managed] of [[ADMIN, []], [null, [ADMIN]]] as const) {
      expect(seen(await run(user(other, boundary, doc(trusts()), managed, [known])))).toEqual(VALIDATED);
      const input = suppliedByUser(user(other, boundary, doc(trusts()), managed, [{ ...known, ...change }]), evaluator);
      const e = await exposed(input);
      expect([e.classification.engineStatus, e.outcome, e.reasons.filter((r) => r.code === 'source-not-complete').map((r) => r.source).join()]).toEqual(['unknown', 'UNKNOWN', expect.stringMatching(/\(conflict, managed policy\)/u)]);
      const good = await run(user(other, boundary, doc(trusts()), managed, [known]));
      const v = await exposeClassification({ ...good.classification, binding: e.classification.binding }, input);
      expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((x) => x.status !== 'pass').map((x) => `${x.id} ${x.detail}`)]).toEqual(['UNKNOWN', ['policies the snapshot and the group evidence disagree about a managed policy of the caller']]);
    }
  });
});

describe('group evidence about several policies', () => {
  const LAST = P('Zed');
  const base = (boundary: string, known: ManagedPolicySpec): GroupCase => ({ groups: [], opsMembers: [], devMembers: [], world: { principals: [{ arn: BOB, type: 'user', uniqueId: BOB_ID, inline: { ask: doc(allow()) }, boundary }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }], managedPolicies: [known] } });
  it('is compared policy by policy, not only for the first of a list', async () => {
    const at = (last: object): SuppliedRequestInput =>
      suppliedByUser({ ...base(LAST, { arn: LAST, doc: doc(allow()), version: 'v1' }), managedListing: 'missing', more: (w) => {
        w.managedListing(OPS.arn, [ADMIN, LAST], { groupId: OPS.groupId, at: LISTED });
        for (const [n, arn, d] of [[1, ADMIN, doc(allow())], [2, LAST, last]] as const) {
          w.policy(arn, pid(n), 'v1', { at: LISTED });
          w.version(arn, 'v1', true, w.doc(`several-${String(n)}.json`, JSON.stringify(d)), { at: LISTED });
        }
      } }, evaluator);
    const good = await exposed(at(doc(allow())));
    const input = at(doc(deny()));
    const e = await exposed(input);
    expect([seen(good), e.classification.engineStatus, e.outcome]).toEqual([VALIDATED, 'unknown', 'UNKNOWN']);
    const v = await exposeClassification({ ...good.classification, binding: e.classification.binding }, input);
    expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((x) => x.status !== 'pass').map((x) => `${x.id} ${x.detail}`)]).toEqual(['UNKNOWN', ['policies the snapshot and the group evidence disagree about a managed policy of the caller']]);
  });
  it('does not contradict the snapshot with what it does not know', async () => {
    const known = { arn: ADMIN, doc: doc(allow()), version: 'v2' };
    expect(seen(await exposed(suppliedByUser({ ...base(ADMIN, known), managed: doc(allow()), defaultVersion: 'unknown' }, evaluator)))).toEqual(VALIDATED);
    // The version is known here, and no document of it.
    const more = (w: GroupWorld): void => {
      w.managedListing(OPS.arn, [ADMIN], { groupId: OPS.groupId, at: LISTED });
      w.policy(ADMIN, pid(1), 'v2', { at: LISTED });
    };
    expect(seen(await exposed(suppliedByUser({ ...base(ADMIN, known), managedListing: 'missing', more }, evaluator)))).toEqual(VALIDATED);
  });
});

describe('group evidence that contradicts itself', () => {
  it.each([
    ['the document', (w: GroupWorld) => w.version(ADMIN, 'v2', true, w.doc('second.json', JSON.stringify(doc(deny()))), { at: LISTED })],
    ['the default version', (w: GroupWorld) => w.version(ADMIN, 'v3', true, w.doc('third.json', JSON.stringify(doc(deny()))), { at: LISTED })],
    ['the document, one of which is refused,', (w: GroupWorld) => w.version(ADMIN, 'v2', true, w.doc('refused.json', '{"Version":"2012-10-17","Version":"2012-10-17","Statement":[]}'), { at: LISTED })],
  ] as const)('about %s of a policy the caller has too leaves the request open', async (_name, more) => {
    const known = { arn: ADMIN, doc: doc(allow()), version: 'v2' };
    const at = (c: GroupCase): GroupCase => ({ inline: { ask: doc(allow()) }, managed: doc(allow()), groups: [], opsMembers: [], devMembers: [], world: { principals: [{ arn: BOB, type: 'user', uniqueId: BOB_ID, inline: { ask: doc(allow()) }, boundary: ADMIN }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }], managedPolicies: [known] }, ...c });
    const input = suppliedByUser(at({ more }), evaluator);
    const [good, e] = [await exposed(suppliedByUser(at({}), evaluator)), await exposed(input)];
    expect([seen(good), e.classification.engineStatus, e.outcome]).toEqual([VALIDATED, 'unknown', 'UNKNOWN']);
    const v = await exposeClassification({ ...good.classification, binding: e.classification.binding }, input);
    expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((x) => x.status !== 'pass').map((x) => x.id)]).toEqual(['UNKNOWN', ['policies']]);
  });
});

it('group evidence about another policy says nothing of the boundary', async () => {
  const world = { principals: [{ arn: BOB, type: 'user', uniqueId: BOB_ID, inline: { ask: doc(allow()) }, boundary: LIMIT }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }], managedPolicies: [limit(allow())] } as const;
  expect(seen(await exposed(suppliedByUser({ inline: { ask: doc(allow()) }, managed: doc(OTHER), world }, evaluator)))).toEqual(VALIDATED);
});

describe('a step that changes the managed policies or the boundary of the caller', () => {
  const ASK = { ask: doc(allow()) };
  /** What the position after the change says of the request of `app`, when `app` begins as `caller` says. */
  const after = async (caller: Partial<PrincipalSpec>, changes: readonly Change[]): Promise<unknown> => {
    const input = historyCase({ changes, groups: groupsOf({}, 'AIDAEXAMPLEEXAMPLE01'), world: { principals: [
      { arn: BOB, type: 'user', uniqueId: 'AIDAEXAMPLEEXAMPLE01', inline: {}, boundary: null },
      { arn: CALLER, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE01', trust: names(BOB), boundary: null, ...caller, inline: { ...caller.inline, itself: doc(CHANGES_ITSELF) } },
      { arn: TARGET, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE02', trust: doc(trusts()), boundary: null },
    ], managedPolicies: [limit(allow(), CHANGES_ITSELF), { arn: EXTRA, doc: doc(OTHER, CHANGES_ITSELF) }] } }, evaluator);
    const r = await classifyHistory(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    const v = await verifyHistoryClassification({ ...input, classification: r.value, profileDigest: fragmentProfileDigest(fragmentProfile()), read: async (ref) => { const x = await input.store.read(ref); return x.ok ? x.value : null; } });
    return [r.value.positions.map((p) => [p.stepId, p.classification?.engineStatus]), v.status, v.outcome];
  };
  // The role may change itself, and so may each of its boundaries.
  const at = (n: number, last: 'allowed-in-every-region' | 'denied-in-every-region'): unknown => [
    [['s1', 'allowed-in-every-region'], ...Array.from({ length: n }, (_, i) => [`o${String(i + 1)}`, 'allowed-in-every-region']), ['s2', last]],
    'VERIFIED',
    last === 'denied-in-every-region' ? 'REJECTED' : 'VALIDATED',
  ];
  it.each([
    ['sets a boundary that allows', { inline: ASK }, [{ op: 'limit', policyArn: LIMIT }], 'allowed-in-every-region'],
    ['sets a boundary that does not', { inline: ASK }, [{ op: 'limit', policyArn: EXTRA }], 'denied-in-every-region'],
    ['replaces a boundary that allows', { inline: ASK, boundary: LIMIT }, [{ op: 'limit', policyArn: EXTRA }], 'denied-in-every-region'],
    ['replaces a boundary that does not', { inline: ASK, boundary: EXTRA }, [{ op: 'limit', policyArn: LIMIT }], 'allowed-in-every-region'],
    ['removes a boundary', { inline: ASK, boundary: EXTRA }, [{ op: 'unlimit' }], 'allowed-in-every-region'],
    ['attaches a policy', {}, [{ op: 'attach', policyArn: LIMIT }], 'allowed-in-every-region'],
    ['detaches a policy', { managed: [LIMIT] }, [{ op: 'detach', policyArn: LIMIT }], 'denied-in-every-region'],
    ['attaches one and then sets a boundary', {}, [{ op: 'attach', policyArn: LIMIT }, { op: 'limit', policyArn: EXTRA }], 'denied-in-every-region'],
  ] as const)('%s', async (_name, caller, changes, last) => {
    expect(await after(caller, changes)).toEqual(at(changes.length, last));
  });
});

describe('a role assumed on the way', () => {
  it('is limited by its own boundary at the position it asks from', async () => {
    const at = async (statement: object): Promise<unknown> => {
      const roleTrust = doc(trusts());
      const input = historyCase({ groups: groupsOf({}, 'AIDAEXAMPLEEXAMPLE01'), world: { principals: [
        { arn: BOB, type: 'user', uniqueId: 'AIDAEXAMPLEEXAMPLE01', inline: {}, boundary: null },
        { arn: CALLER, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE01', trust: names(BOB), inline: { ask: doc(allow()) }, boundary: LIMIT },
        { arn: TARGET, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE02', trust: roleTrust, boundary: null },
      ], managedPolicies: [limit(statement)] } }, evaluator);
      const r = await classifyHistory(input);
      if (!r.ok) throw new Error(r.issues.join('; '));
      const v = await verifyHistoryClassification({ ...input, classification: r.value, profileDigest: fragmentProfileDigest(fragmentProfile()), read: async (ref) => { const x = await input.store.read(ref); return x.ok ? x.value : null; } });
      return [r.value.engineStatus, r.value.decidedBy, v.status, v.outcome];
    };
    expect([await at(allow()), await at(OTHER)]).toEqual([['allowed-at-every-position', null, 'VERIFIED', 'VALIDATED'], ['denied-at-a-position', 's2', 'VERIFIED', 'REJECTED']]);
  });
});
