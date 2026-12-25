// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The baseline of isolated steps next to the product (M7b): the same path
 * files, the same evidence and the real evaluator. The product is run through
 * its own commands, so what differs is what composition adds.
 */
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { baseline, reasonsOf } from '../../src/application/benchmark/baseline.js';
import { classify } from '../../src/application/classify.js';
import { classifyPath } from '../../src/application/classify-path.js';
import { runCli } from '../../src/application/cli.js';
import type { CommandOutcome } from '../../src/application/validate.js';
import { contradictedDeclarations, isolatedSteps } from '../../src/benchmark/index.js';
import { BASELINE_LIMITS, BaselineResult, PathSpec, Snapshot, isolatedOutcome, type ExposedOutcome } from '../../src/domain/index.js';
import { canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { SCRATCH, groupRun, printed, saved, tree, worldRun, type At, type Json } from '../application/classify-world.js';
import type { Evaluator } from '../../src/ports/index.js';
import { requireBuild, workerFactory } from '../application/m3-world.js';
import { MEMBER } from '../validation/world.js';
import { BOB, BOB_ID } from '../verification/group-request-world.js';
import { TARGET, allow, deny, doc, trusts } from '../verification/request-world.js';
import { chain, launches, principal, sessionIn, thenReads, type Assumption } from './path-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });
afterAll(() => {
  SCRATCH.dispose();
});

const role = (name: string): string => `arn:aws:iam::${MEMBER}:role/${name}`;
const [APP, OTHER, STRONG, GONE, LAST, SOURCED, NAMED, UNSOURCED] = [role('app'), role('other'), role('strong'), role('gone'), role('last'), role('sourced'), role('named'), role('unsourced')];
const BUCKET = 'arn:aws:s3:::data-1';
const [AGENT, KNOWN, MFA] = ['aws:UserAgent', 'console', 'aws:MultiFactorAuthPresent'];
const byAgent: Pick<Assumption, 'context' | 'domains'> = {
  context: [{ key: AGENT, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'agent', scope: 'per-request' } }],
  domains: [{ key: AGENT, valued: 'single', absent: false, empty: false, values: [KNOWN, 'other'], assumptionId: 'no-endpoint' }],
};
const FIRST: Assumption = { id: 's1', from: BOB, to: TARGET };
const second = (to: string, over: Partial<Assumption> = {}): Assumption => ({ id: 's2', from: TARGET, to, session: sessionIn(TARGET, 's1'), ...over });

let groups: { readonly fixture: string; readonly config: string };
let at: At;
let snapshot: Snapshot;
beforeAll(async () => {
  requireBuild();
  ({ groups } = await groupRun());
  const of = (arn: string, uniqueId: string, inline: Readonly<Record<string, object>>, condition?: object) => ({ arn, type: 'role' as const, uniqueId, trust: doc(trusts(condition)), inline, boundary: null });
  at = await worldRun({
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
      of(TARGET, 'AROATARGETTARGETTAR1', { ask: doc(allow(undefined, { Resource: [APP, STRONG, SOURCED, NAMED, UNSOURCED] }), deny(undefined, { Resource: OTHER })) }),
      of(APP, 'AROAAPPAPPAPPAPPAPP1', { ask: doc(allow(undefined, { Resource: [LAST, STRONG] }), allow(undefined, { Action: 's3:GetObject', Resource: `${BUCKET}/open` })) }),
      of(OTHER, 'AROAOTHEROTHEROTHER1', {}),
      of(LAST, 'AROALASTLASTLASTLAS1', {}),
      of(STRONG, 'AROASTRONGSTRONGSTR1', { ask: doc(allow(undefined, { Resource: LAST, Condition: { StringEquals: { [AGENT]: KNOWN } } })) }, { StringEquals: { [AGENT]: KNOWN } }),
      of(SOURCED, 'AROASOURCEDSOURCEDS1', {}, { StringEquals: { 'aws:SourceIdentity': 'someone' } }),
      of(NAMED, 'AROANAMEDNAMEDNAMED1', {}, { StringEquals: { 'sts:RoleSessionName': 'other-name' } }),
      of(UNSOURCED, 'AROAUNSOURCEDUNSOUR1', {}, { Null: { 'sts:SourceIdentity': 'true' } }),
    ],
    resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: null, policy: null }],
  });
  const store = await FsArtifactStore.openReadOnly(at.workspace);
  try {
    const run = await store.readRun(at.run);
    const ref = run.ok ? run.value.manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref : undefined;
    const bytes = ref === undefined ? null : await store.read(ref);
    if (bytes?.ok !== true) throw new Error('no snapshot');
    snapshot = Snapshot.parse(JSON.parse(new TextDecoder().decode(bytes.value)));
  } finally {
    await store.dispose();
  }
});

const digest = (v: unknown): string => {
  const d = canonicalDigest(v);
  if (!d.ok) throw new Error(d.error);
  return d.value;
};
const run = (spec: unknown, output: string, given: typeof groups | null = groups): Promise<CommandOutcome> => baseline({ ...at, path: saved('path.json', spec), groups: given, output, evaluatorFactory: workerFactory });
const measured = async (spec: unknown, given: typeof groups | null = groups): Promise<BaselineResult> => {
  const output = SCRATCH.fresh('baseline.json');
  const summary = printed(await run(spec, output, given));
  const bytes = readFileSync(output);
  expect(summary['sha256']).toBe(sha256Hex(bytes));
  return BaselineResult.parse(JSON.parse(bytes.toString('utf8')));
};
const product = async (spec: unknown): Promise<Json> => printed(await classifyPath({ ...at, path: saved('path.json', spec), groups, evaluatorFactory: workerFactory }));
const codes = (r: BaselineResult, step: number): string[] => r.steps[step - 1]?.reasons.map((x) => x.code) ?? [];
const outcomes = (r: BaselineResult): ExposedOutcome[] => r.steps.map((s) => s.outcome);

describe('the outcome of isolated steps', () => {
  const ALL = ['VALIDATED', 'CONDITIONAL', 'UNKNOWN', 'REJECTED'] as const;

  it('gives every request a place of its own, after the step that asks for it', () => {
    const places = isolatedSteps(PathSpec.parse(chain(BOB, [{ ...FIRST, sourceIdentity: 'someone', sessionTags: ['team'] }, second(APP)])), snapshot);
    expect(places.map((s) => [s.position, (s.part ?? s.step)?.stepId])).toEqual([[1, 's1'], [2, 's1.set-source-identity'], [3, 's1.tag-session'], [4, 's2']]);
  });

  it('is the worst one, on every combination of up to four steps', () => {
    let lists: (typeof ALL)[number][][] = [[]];
    let seen = 0;
    for (let length = 1; length <= 4; length += 1) {
      lists = lists.flatMap((l) => ALL.map((o) => [...l, o]));
      for (const l of lists) {
        seen += 1;
        expect([l, isolatedOutcome(l)]).toEqual([l, ALL[Math.max(...l.map((o) => ALL.indexOf(o)))]]);
      }
    }
    expect(seen).toBe(4 + 16 + 64 + 256);
    expect(isolatedOutcome([])).toBe('UNKNOWN');
  });

  it('does not depend on their order', () => {
    const list = fc.array(fc.constantFrom(...ALL), { minLength: 1, maxLength: 12 });
    fc.assert(fc.property(list.chain((l) => fc.tuple(fc.constant(l), fc.shuffledSubarray(l, { minLength: l.length, maxLength: l.length }))), ([a, b]) => isolatedOutcome(a) === isolatedOutcome(b)));
  });
});

describe('the baseline next to the product', () => {
  it('agrees on steps that do not affect one another', async () => {
    const paths: readonly (readonly [readonly Assumption[], ExposedOutcome])[] = [
      [[FIRST], 'VALIDATED'],
      [[FIRST, second(APP)], 'VALIDATED'],
      [[FIRST, second(OTHER)], 'REJECTED'],
      [[FIRST, second(STRONG, byAgent)], 'CONDITIONAL'],
      [[FIRST, second(APP), { id: 's3', from: APP, to: LAST, session: sessionIn(APP, 's2') }], 'VALIDATED'],
    ];
    for (const [moves, expected] of paths) {
      const spec = chain(BOB, moves);
      const [b, p] = [await measured(spec), await product(spec)];
      expect([moves.length, b.engineOutcome, b.outcome, p['bound'], p['outcome']]).toEqual([moves.length, expected, expected, true, expected]);
      expect(b.pathDigest).toBe(p['pathDigest']);
      expect(b.steps.every((s) => s.verificationStatus === 'VERIFIED')).toBe(true);
    }
  });

  it('asks for the reading of an object as the product does', async () => {
    const reads = (key: string, session = sessionIn(APP, 's2')): Json => thenReads(chain(BOB, [FIRST, second(APP)]), `${BUCKET}/${key}`, { from: APP, session });
    for (const [key, expected] of [['open', 'VALIDATED'], ['closed', 'REJECTED']] as const) {
      const [b, p] = [await measured(reads(key)), await product(reads(key))];
      expect([b.outcome, p['bound'], p['outcome']]).toEqual([expected, true, expected]);
    }
    // The permission on the key is not asked for here, and a denial of the object does not need it.
    for (const [key, expected] of [['open', 'UNKNOWN'], ['closed', 'REJECTED']] as const) {
      const spec = thenReads(chain(BOB, [FIRST, second(APP)]), `${BUCKET}/${key}`, { from: APP, session: sessionIn(APP, 's2'), keyArn: `arn:aws:kms:eu-west-1:${MEMBER}:key/1234abcd` });
      expect((await measured(spec)).outcome).toBe(expected);
    }
    const question = (spec: Json) => isolatedSteps(PathSpec.parse(spec), snapshot)[2]?.question;
    const refused = { ask: false, reason: { code: 'request-mismatch', stage: 'input' } };
    expect(question(reads('open'))).toMatchObject({ ask: true, sessionAdded: true });
    expect(question(reads('open', sessionIn(TARGET, 's1')))).toEqual(refused);
    const other = structuredClone(reads('open'));
    ((other['candidate'] as { transitions: Json[] }).transitions[2] as Json)['target'] = principal(`${BUCKET}/open`);
    expect(question(other)).toEqual(refused);
    const asked = structuredClone(reads('open'));
    ((asked['requests'] as { spec: Json }[])[2]?.spec as Json)['resourceArn'] = `${BUCKET}/other`;
    expect(question(asked)).toEqual(refused);
  });

  it('gives a single step the outcome of the request alone', async () => {
    for (const given of [groups, null]) {
      const spec = chain(BOB, [FIRST]);
      const b = await measured(spec, given);
      const [request] = spec['requests'] as { spec: Json }[];
      const alone = printed(await classify({ ...at, request: saved('request.json', request?.spec), domains: null, groups: given, output: 'summary', evaluatorFactory: workerFactory }));
      expect([b.outcome, b.steps[0]?.snapshotDigest, b.steps[0]?.sessionAdded]).toEqual([alone['outcome'], b.snapshotDigest, false]);
      expect(b.groupEvidenceDigest === null).toBe(given === null);
      expect(b.outcome).toBe(given === null ? 'UNKNOWN' : 'VALIDATED');
    }
  });

  it('differs where two steps depend on their context', async () => {
    const spec = chain(BOB, [FIRST, second(STRONG, byAgent), { id: 's3', from: STRONG, to: LAST, session: sessionIn(STRONG, 's2'), ...byAgent }]);
    const [b, p] = [await measured(spec), await product(spec)];
    expect(outcomes(b)).toEqual(['VALIDATED', 'CONDITIONAL', 'CONDITIONAL']);
    expect(b.steps.map((s) => s.dependsOn)).toEqual([null, AGENT.toLowerCase(), AGENT.toLowerCase()]);
    expect([b.engineOutcome, b.outcome]).toEqual(['CONDITIONAL', 'CONDITIONAL']);
    expect([p['bound'], p['outcome']]).toEqual([true, 'UNKNOWN']);
  });
});

describe('what a step is asked on', () => {
  it('is the initial snapshot, with the identity of the session and nothing else', () => {
    const spec = PathSpec.parse(chain(BOB, [FIRST, second(APP)]));
    const [one, two] = isolatedSteps(spec, snapshot).map((s) => s.question);
    if (one?.ask !== true || two?.ask !== true) throw new Error('not asked');
    expect([one.snapshot === snapshot, one.sessionAdded, two.sessionAdded]).toEqual([true, false, true]);
    const [identity] = two.snapshot.identities.slice(-1);
    expect([identity?.arn, identity?.entityType]).toEqual([sessionIn(TARGET, 's1'), 'session']);
    const without = { ...two.snapshot, identities: two.snapshot.identities.slice(0, -1), aliases: two.snapshot.aliases.slice(0, -1), effective: two.snapshot.effective.filter((e) => e.subject !== identity?.identityId) };
    expect(digest(without)).toBe(digest(snapshot));
    expect(two.snapshot.effective.length).toBe(snapshot.effective.length + 2);
  });

  it('is what the result names', async () => {
    const spec = chain(BOB, [FIRST, second(APP)]);
    const b = await measured(spec);
    const questions = isolatedSteps(PathSpec.parse(spec), snapshot).map((s) => (s.question.ask ? digest(s.question.snapshot) : null));
    expect(b.steps.map((s) => s.snapshotDigest)).toEqual(questions);
    expect(b.snapshotDigest).toBe(digest(snapshot));
    expect(b.steps.map((s) => s.requestDigest)).toEqual((spec['requests'] as Json[]).map((r) => digest(r['spec'])));
  });

  it('does not change with what the other steps are', async () => {
    const last = { id: 's3', from: APP, to: LAST, session: sessionIn(APP, 's2') };
    const base = isolatedSteps(PathSpec.parse(chain(BOB, [FIRST, second(APP), last])), snapshot);
    const befores: readonly Assumption[] = [second(OTHER), second(STRONG, byAgent), second(APP, { sourceIdentity: 'someone' }), { ...second(GONE) }];
    for (const before of befores) {
      const changed = isolatedSteps(PathSpec.parse(chain(BOB, [{ ...FIRST, sessionTags: ['team'] }, before, last])), snapshot);
      const of = (all: typeof base, stepId: string): string => digest({ ...all.find((s) => s.request?.stepId === stepId), position: 0 });
      expect(of(changed, 's3')).toBe(of(base, 's3'));
      expect(of(changed, 's2')).not.toBe(of(base, 's2'));
    }
    const [plain, denied] = [await measured(chain(BOB, [FIRST, second(APP), last])), await measured(chain(BOB, [FIRST, second(OTHER), last]))];
    expect(denied.steps[2]).toEqual(plain.steps[2]);
    expect(denied.outcome).toBe('REJECTED');
  });

  it('is the session of the evidence when the evidence has it', () => {
    const spec = PathSpec.parse(chain(BOB, [FIRST, second(APP)]));
    const asked = isolatedSteps(spec, snapshot)[1]?.question;
    if (asked?.ask !== true) throw new Error('not asked');
    const again = isolatedSteps(spec, asked.snapshot)[1]?.question;
    expect(again).toMatchObject({ ask: true, sessionAdded: false });
    expect(again?.ask === true && again.snapshot === asked.snapshot).toBe(true);
  });
});

describe('a step that cannot be asked', () => {
  const reason = (edit: (spec: Json) => void, step = 2, over = snapshot): string | null => {
    const spec = structuredClone(chain(BOB, [FIRST, second(APP)]));
    edit(spec);
    const q = isolatedSteps(PathSpec.parse(spec), over)[step - 1]?.question;
    return q === undefined ? null : q.ask ? 'asked' : q.reason.code;
  };
  const list = (spec: Json, key: string): Json[] => (key === 'transitions' ? (spec['candidate'] as Json)[key] : spec[key]) as Json[];
  const requestOf = (spec: Json): Json => (list(spec, 'requests')[1] as Json)['spec'] as Json;

  it('is unknown and never denied, and says why', () => {
    expect(reason(() => undefined)).toBe('asked');
    expect(reason((s) => { list(s, 'requests').pop(); })).toBe('no-request');
    expect(reason((s) => { delete requestOf(s)['action']; })).toBe('request-malformed');
    expect(reason((s) => { requestOf(s)['action'] = 'sts:TagSession'; })).toBe('request-mismatch');
    expect(reason((s) => { requestOf(s)['resourceArn'] = OTHER; })).toBe('request-mismatch');
    expect(reason((s) => { requestOf(s)['principalArn'] = BOB; })).toBe('request-mismatch');
    expect(reason((s) => { requestOf(s)['principalArn'] = sessionIn(APP, 's1'); })).toBe('request-mismatch');
    expect(reason((s) => { requestOf(s)['principalArn'] = sessionIn(TARGET, 's1').replace('arn:aws:', 'arn:aws-cn:'); })).toBe('request-mismatch');
    expect(reason((s) => { requestOf(s)['principalArn'] = `${sessionIn(TARGET, 's1')}/more`; })).toBe('request-mismatch');
    expect(reason((s) => { (list(s, 'transitions')[1] as Json)['target'] = principal(OTHER); })).toBe('request-mismatch');
    expect(reason((s) => { (list(s, 'transitions')[1] as Json)['actor'] = { kind: 'account', accountId: MEMBER }; })).toBe('request-mismatch');
    expect(reason((s) => { list(s, 'steps').pop(); list(s, 'requests').pop(); })).toBe('no-step');
    expect(reason((s) => { list(s, 'transitions').pop(); })).toBe('no-step');
  });

  it('is unknown when the initial snapshot does not have who acts or what is assumed', () => {
    const withdrawn = (arn: string, existence: 'superseded' | 'unknown'): Snapshot => ({ ...snapshot, identities: snapshot.identities.map((i) => (i.arn === arn ? { ...i, existence } : i)) });
    for (const arn of [TARGET, APP]) for (const existence of ['superseded', 'unknown'] as const) expect(reason(() => undefined, 2, withdrawn(arn, existence))).toBe('absent-in-initial-snapshot');
    const twice: Snapshot = { ...snapshot, identities: [...snapshot.identities, ...snapshot.identities.filter((i) => i.arn === TARGET).map((i) => ({ ...i, identityId: `${i.identityId}:again` }))] };
    expect(reason(() => undefined, 2, twice)).toBe('absent-in-initial-snapshot');
    const renamed: Snapshot = { ...snapshot, aliases: snapshot.aliases.map((a) => (a.alias.endsWith(TARGET) ? { ...a, current: null } : a)) };
    expect(reason(() => undefined, 2, renamed)).toBe('absent-in-initial-snapshot');
  });

  /** One declared key of the second request, or a domain for it. */
  const says = (key: string, value: string | readonly string[] | null): Partial<Assumption> => ({ context: [{ key, value: value === null ? { state: 'known-absent' } : { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] });
  const domain = (key: string): Partial<Assumption> => ({ domains: [{ key, valued: 'single', absent: true, empty: false, values: ['a', 'b'], assumptionId: 'no-endpoint' }] });

  it('is unknown when its request says something else than the step itself passes, as in the product', async () => {
    const passes: Partial<Assumption> = { sourceIdentity: 'someone', sessionTags: ['Team', 'cost'], transitiveTagKeys: ['Team'] };
    const asked = (over: Partial<Assumption>): string => {
      const q = isolatedSteps(PathSpec.parse(chain(BOB, [FIRST, second(APP, over)])), snapshot)[1]?.question;
      return q?.ask === true ? 'asked' : (q?.reason.code ?? '');
    };
    const same: readonly Partial<Assumption>[] = [
      says('sts:RoleSessionName', 'session-s2'), says('sts:SourceIdentity', null), says('aws:TagKeys', null), says('aws:RequestTag/team', null),
      { ...passes, ...says('sts:SourceIdentity', 'someone') }, { ...passes, ...says('aws:TagKeys', ['cost', 'Team']) }, { ...passes, ...says('sts:TransitiveTagKeys', ['Team']) }, { ...passes, ...says('aws:RequestTag/team', 'x') },
      // What the session has from an earlier step, and what is no part of the call.
      says('aws:SourceIdentity', 'whoever'), says('aws:TokenIssueTime', '2026-11-30T00:00:00Z'), domain('aws:SourceIdentity'), domain('aws:PrincipalTag/team'), domain('aws:TokenIssueTime'),
      // A session hands its source identity on, and this step does not name one.
      says('sts:SourceIdentity', 'someone'), domain('sts:SourceIdentity'),
    ];
    for (const over of same) expect([over, asked(over)]).toEqual([over, 'asked']);
    const other: readonly Partial<Assumption>[] = [
      says('sts:RoleSessionName', 'other-name'), says('STS:rolesessionname', null), says('aws:TagKeys', ['Team']), says('aws:RequestTag/Team', 'x'),
      { ...passes, ...says('sts:SourceIdentity', 'another') }, { ...passes, ...says('sts:SourceIdentity', null) }, { ...passes, ...says('aws:TagKeys', ['Team']) }, { ...passes, ...says('aws:TagKeys', ['Team', 'cost', 'more']) },
      { ...passes, ...says('sts:TransitiveTagKeys', ['Team', 'cost']) }, { ...passes, ...says('aws:RequestTag/Team', null) },
      ...['sts:RoleSessionName', 'aws:TagKeys', 'sts:TransitiveTagKeys', 'aws:RequestTag/Team'].map(domain), { ...passes, ...domain('sts:SourceIdentity') },
    ];
    for (const over of other) expect([over, asked(over)]).toEqual([over, 'request-mismatch']);
    for (const value of ['other-name', null]) {
      const spec = chain(BOB, [FIRST, second(NAMED, says('sts:RoleSessionName', value))]);
      const [b, p] = [await measured(spec), await product(spec)];
      expect([value, b.engineOutcome, b.outcome, codes(b, 2), p['outcome']]).toEqual([value, 'UNKNOWN', 'UNKNOWN', ['request-mismatch'], 'UNKNOWN']);
    }
  });

  it('does not see that time goes back between two steps, which `check` names', async () => {
    const spec = chain(BOB, [{ ...FIRST, ...says('aws:CurrentTime', '2026-11-30T11:00:00Z') }, second(APP, says('aws:CurrentTime', '2026-11-30T10:00:00Z'))]);
    const [b, p] = [await measured(spec), await product(spec)];
    expect([b.outcome, p['outcome'], contradictedDeclarations(PathSpec.parse(spec))]).toEqual(['VALIDATED', 'UNKNOWN', [{ code: 'contradicted-time', stepId: 's2', key: 'aws:CurrentTime' }]]);
  });

  it('leaves unknown what no request has, as the product does, or `check` names it', async () => {
    const [now, issued, noon] = ['aws:CurrentTime', 'aws:TokenIssueTime', '2026-11-30T12:00:00Z'];
    const together = (...all: readonly Partial<Assumption>[]): Partial<Assumption> => ({ context: all.flatMap((x) => x.context ?? []) });
    const path = (first: Partial<Assumption>, then: Partial<Assumption> = {}): Json => chain(BOB, [{ ...FIRST, ...first }, second(APP, then)]);
    const cases: readonly (readonly [string, Json, readonly string[]])[] = [
      ['credentials that have ended', path({}, together(says(issued, noon), says(now, '2026-12-01T00:00:01Z'))), ['s2']],
      ['an issue after the request', path({}, together(says(issued, noon), says(now, '2026-11-30T11:59:59Z'))), ['s2']],
      ['credentials that have ended since the step that gave them', path(says(now, noon), says(now, '2026-12-01T00:00:01Z')), ['s2']],
      ['a user with a key of a function', path(says('lambda:SourceFunctionArn', 'f')), ['s1']],
      ['a user with a source identity', path(says('aws:SourceIdentity', 'someone')), ['s1']],
      ['a user that says it has no second factor', path(says(MFA, 'false')), ['s1']],
      ['no TLS', path(says('aws:SecureTransport', 'false')), []],
      ['nothing said of TLS', path({}, says('aws:SecureTransport', null)), []],
      ['a private address', path(says('aws:SourceIp', '10.0.0.1')), []],
      ['a region that is none', path({}, says('aws:RequestedRegion', 'mars')), ['s2']],
      ['no agent', path(says('aws:UserAgent', null)), []],
      ['a list for one value', path(says('aws:UserAgent', ['a'])), []],
    ];
    for (const [what, spec, named] of cases) {
      const [b, p] = [await measured(spec), await product(spec)];
      const told = contradictedDeclarations(PathSpec.parse(spec)).map((n) => n.stepId);
      expect([what, p['outcome'], told, b.outcome === 'UNKNOWN' || told.length > 0]).toEqual([what, 'UNKNOWN', named, true]);
    }
    const possible = path(says(now, noon), together(says(issued, noon), says(now, '2026-12-01T00:00:00Z'), says('aws:SecureTransport', 'true')));
    expect([(await measured(possible)).outcome, (await product(possible))['outcome'], contradictedDeclarations(PathSpec.parse(possible))]).toEqual(['VALIDATED', 'VALIDATED', []]);
  });

  it('has the source identity that its session hands on, as in the product', async () => {
    const handed = says('sts:SourceIdentity', 'someone');
    const [b, p] = await Promise.all([measured, product].map((f) => f(chain(BOB, [{ ...FIRST, sourceIdentity: 'someone', beside: true }, second(UNSOURCED, { ...handed, beside: true })]))));
    expect([(p as Json)['bound'], (p as Json)['outcome']]).toEqual([true, 'REJECTED']);
    expect(b).toMatchObject({ engineOutcome: 'REJECTED', outcome: 'REJECTED', steps: [{ stepId: 's1', outcome: 'VALIDATED' }, { stepId: 's1.set-source-identity' }, { stepId: 's2', outcome: 'REJECTED', reasons: [] }, { stepId: 's2.set-source-identity' }] });
    // A user has no session that could hand one on.
    const asked = isolatedSteps(PathSpec.parse(chain(BOB, [{ ...FIRST, ...handed }])), snapshot)[0]?.question;
    expect(asked).toEqual({ ask: false, reason: { code: 'request-mismatch', stage: 'input' } });
  });

  it('is unknown when it says something that the credentials of a user, or the step, settle', () => {
    const varies = (key: string): Json => ({ declaredContext: [{ key, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'v', scope: 'per-request' } }] });
    const present = (key: string): Json => ({ declaredContext: says(key, 'true').context });
    const never = (key: string): Json => ({ declaredContext: says(key, null).context });
    const asked = (spec: Json, i: number, change: Json, domains: readonly unknown[] = []): string => {
      const requests = (spec['requests'] as { readonly spec: Json }[]).map((x, k) => (k === i ? { ...x, spec: { ...x.spec, ...change }, domains } : x));
      const q = isolatedSteps(PathSpec.parse({ ...spec, requests }), snapshot).find((s) => s.request?.stepId === (requests[i] as unknown as { stepId: string }).stepId)?.question;
      return q?.ask === true ? 'asked' : (q?.reason.code ?? '');
    };
    const [assumes, reads] = [chain(BOB, [FIRST]), thenReads(chain(BOB, [FIRST]), `${BUCKET}/open`, { from: BOB, session: BOB })];
    const wrong = 'request-mismatch';
    // A user can pass the code of a second factor when it assumes a role, and not when it reads an object.
    expect([asked(assumes, 0, present(MFA)), asked(assumes, 0, varies(MFA)), asked(reads, 1, {}), asked(reads, 1, never(MFA)), asked(reads, 1, present(MFA)), asked(reads, 1, varies(MFA)), asked(reads, 1, present('aws:MultiFactorAuthAge'))]).toEqual(['asked', wrong, 'asked', 'asked', wrong, wrong, wrong]);
    // No request with long-term credentials says that it has none; that of a session can.
    const none = { declaredContext: says(MFA, 'false').context };
    const factor = (values: readonly string[]): readonly unknown[] => [{ key: MFA, valued: 'single', absent: true, empty: false, values, assumptionId: 'no-endpoint' }];
    expect([asked(assumes, 0, none), asked(assumes, 0, {}, factor(['true', 'false'])), asked(assumes, 0, {}, factor(['true'])), asked(chain(BOB, [FIRST, second(APP)]), 1, none), asked(chain(BOB, [FIRST, second(APP)]), 1, {}, factor(['false']))]).toEqual([wrong, wrong, 'asked', 'asked', 'asked']);
    expect([asked(assumes, 0, varies('aws:TokenIssueTime')), asked(assumes, 0, never('aws:TokenIssueTime'))]).toEqual([wrong, 'asked']);
    // What a service or an identity provider puts in the credentials of a role a user never has; what a session has comes from an earlier step.
    for (const key of ['aws:FederatedProvider', 'lambda:SourceFunctionArn', 'ec2:SourceInstanceARN', 'ec2:RoleDelivery', 'aws:Ec2InstanceSourceVpc']) expect([key, asked(assumes, 0, present(key)), asked(reads, 1, varies(key)), asked(reads, 1, never(key))]).toEqual([key, wrong, wrong, 'asked']);
    const again = chain(BOB, [FIRST, second(APP)]);
    for (const key of ['aws:FederatedProvider', 'saml:sub', 'accounts.google.com:aud']) expect([key, asked(again, 1, present(key)), asked(assumes, 0, present(key))]).toEqual([key, 'asked', wrong]);
    // No call of a step is made for a resource, and none that assumes a role by a service.
    for (const key of ['aws:SourceArn', 'aws:SourceAccount']) expect([key, asked(again, 1, present(key)), asked(reads, 1, varies(key)), asked(again, 1, never(key))]).toEqual([key, wrong, wrong, 'asked']);
    const via = 'aws:ViaAWSService';
    expect([asked(again, 1, present(via)), asked(again, 1, varies(via)), asked(again, 1, never(via)), asked(again, 1, { declaredContext: says(via, 'false').context }), asked(again, 1, { declaredContext: says('aws:CalledVia', 'false').context }), asked(reads, 1, present(via))]).toEqual([wrong, wrong, 'asked', 'asked', wrong, 'asked']);
    expect(asked(again, 1, {}, [{ key: 'aws:SourceArn', valued: 'single', absent: true, empty: false, values: ['a'], assumptionId: 'no-endpoint' }])).toBe(wrong);
    // One call has one name for its session and one source identity, whichever it hands on.
    for (const key of ['sts:RoleSessionName', 'sts:SourceIdentity', 'aws:TagKeys', 'aws:RequestTag/team']) expect([key, asked(assumes, 0, varies(key)), asked(again, 1, varies(key))]).toEqual([key, wrong, wrong]);
    expect([asked(assumes, 0, varies('aws:SourceIp')), asked(again, 1, varies('aws:SourceIdentity'))]).toEqual(['asked', 'asked']);
    const launch = launches(TARGET, APP, LAST);
    // The reading of an encrypted object is sent to the region of its key. Of what a launch asks beside its action AWS does not say it.
    const region = 'aws:RequestedRegion';
    const encrypted = thenReads(chain(BOB, [FIRST]), `${BUCKET}/open`, { from: BOB, session: BOB, keyArn: `arn:aws:kms:eu-west-1:${MEMBER}:key/1234abcd` });
    const sent = (value: string | null): Json => ({ declaredContext: says(region, value).context });
    expect([asked(encrypted, 1, sent('eu-west-1')), asked(encrypted, 1, sent('sa-east-1')), asked(encrypted, 1, never(region)), asked(encrypted, 1, varies(region)), asked(encrypted, 1, {}, [{ key: region, valued: 'single', absent: false, empty: false, values: ['eu-west-1'], assumptionId: 'no-endpoint' }])]).toEqual(['asked', wrong, wrong, wrong, wrong]);
    // It comes only over TLS, and an object that no key encrypts also without.
    const tls = 'aws:SecureTransport';
    const over = (spec: Json, value: string | null): string => asked(spec, 1, { declaredContext: says(tls, value).context });
    expect([over(encrypted, 'true'), over(encrypted, 'false'), over(encrypted, null), asked(encrypted, 1, varies(tls)), over(reads, 'false')]).toEqual(['asked', wrong, wrong, wrong, 'asked']);
    for (const i of [0, 3]) expect([asked(launch, i, sent('sa-east-1')), asked(launch, i, varies(region))]).toEqual(['asked', 'asked']);
    expect([asked(reads, 1, sent('sa-east-1')), asked(assumes, 0, sent('sa-east-1'))]).toEqual(['asked', 'asked']);
    for (const i of [0, 3]) {
      expect([asked(launch, i, {}), asked(launch, i, never('ec2:LaunchTemplate')), asked(launch, i, varies('ec2:LaunchTemplate')), asked(launch, i, varies('aws:RequestTag/team')), asked(launch, i, varies('aws:SourceIp'))]).toEqual(['asked', 'asked', wrong, wrong, 'asked']);
      expect(['ec2:InstanceProfile', 'aws:RequestTag/team', 'aws:SourceIp'].map((key) => asked(launch, i, {}, [{ key, valued: 'single', absent: true, empty: false, values: ['a'], assumptionId: 'no-endpoint' }]))).toEqual([wrong, wrong, 'asked']);
    }
  });

  it('is unknown when a user declares when its token was issued', () => {
    const asked = (over: Partial<Assumption>): string => {
      const q = isolatedSteps(PathSpec.parse(chain(BOB, [{ ...FIRST, ...over }])), snapshot)[0]?.question;
      return q?.ask === true ? 'asked' : (q?.reason.code ?? '');
    };
    expect([says('aws:TokenIssueTime', null), says('aws:TokenIssueTime', '2026-11-30T00:00:00Z'), domain('aws:TokenIssueTime')].map(asked)).toEqual(['asked', 'request-mismatch', 'request-mismatch']);
  });

  it('is not a session of a user', () => {
    const spec = chain(BOB, [FIRST]);
    ((spec['requests'] as Json[])[0]?.['spec'] as Json)['principalArn'] = sessionIn(BOB, 's0');
    expect(isolatedSteps(PathSpec.parse(spec), snapshot)[0]?.question).toEqual({ ask: false, reason: { code: 'request-mismatch', stage: 'input' } });
  });

  it('keeps the path unknown, unless another step is denied', async () => {
    const spec = chain(BOB, [FIRST, second(APP)]);
    (spec['requests'] as Json[]).pop();
    const b = await measured(spec);
    expect([outcomes(b), b.outcome, codes(b, 2)]).toEqual([['VALIDATED', 'UNKNOWN'], 'UNKNOWN', ['no-request']]);
    expect(b.steps[1]).toMatchObject({ requestDigest: null, snapshotDigest: null, classificationDigest: null, verificationStatus: null });
    const ghost = await measured(chain(BOB, [FIRST, second(GONE)]));
    expect([ghost.outcome, codes(ghost, 2)]).toEqual(['UNKNOWN', ['absent-in-initial-snapshot']]);
    const refuted = await measured(chain(BOB, [FIRST, second(OTHER), { id: 's3', from: GONE, to: LAST, session: sessionIn(GONE, 's2') }]));
    expect([outcomes(refuted), refuted.outcome]).toEqual([['VALIDATED', 'REJECTED', 'UNKNOWN'], 'REJECTED']);
  });

  it('is unknown when the classifier refuses its domains', async () => {
    const twice = [...(byAgent.domains ?? []), ...(byAgent.domains ?? [])];
    const b = await measured(chain(BOB, [FIRST, second(STRONG, { ...byAgent, domains: twice })]));
    expect([b.outcome, codes(b, 2)]).toEqual(['UNKNOWN', ['request-not-classified']]);
    expect(b.steps[1]?.snapshotDigest).not.toBeNull();
  });
});

describe('what a call needs beside its action', () => {
  it('is asked of what the step itself passes', () => {
    const beside = (over: Partial<Assumption>): unknown[] => isolatedSteps(PathSpec.parse(chain(BOB, [{ ...FIRST, ...over }])), snapshot).slice(1).map((s) => [s.part?.stepId, s.part?.action, s.part?.resource, s.part?.documented]);
    const identity = ['s1.set-source-identity', 'sts:SetSourceIdentity', TARGET, true];
    const tags = ['s1.tag-session', 'sts:TagSession', TARGET, true];
    expect([{}, { sourceIdentity: 'someone' }, { sessionTags: ['team'] }, { sessionTags: ['team'], transitiveTagKeys: ['team'] }, { transitiveTagKeys: ['team'] }, { sourceIdentity: 'someone', sessionTags: ['team'] }].map(beside)).toEqual([[], [identity], [tags], [tags], [tags], [identity, tags]]);
    expect(beside({ beside: true })).toEqual([identity]);
  });

  it('keeps an allowed step unknown without its request, as in the product, and leaves a denied one denied', async () => {
    const [allowed, denied] = [chain(BOB, [{ ...FIRST, sourceIdentity: 'someone' }]), chain(BOB, [FIRST, second(OTHER, { sourceIdentity: 'someone', beside: true })])];
    const [a, d] = [await measured(allowed), await measured(denied)];
    expect([a.engineOutcome, a.outcome, outcomes(a), codes(a, 2)]).toEqual(['UNKNOWN', 'UNKNOWN', ['VALIDATED', 'UNKNOWN'], ['no-request']]);
    expect((await product(allowed))['outcome']).toBe('UNKNOWN');
    expect([d.engineOutcome, d.outcome, outcomes(d)[1]]).toEqual(['REJECTED', 'REJECTED', 'REJECTED']);
    expect((await product(denied))['outcome']).toBe('REJECTED');
  });
});

describe('the baseline command', () => {
  it('leaves the workspace as it was and replaces no file', async () => {
    const before = tree(at.workspace);
    const output = SCRATCH.fresh('baseline.json');
    const spec = chain(BOB, [FIRST, second(APP)]);
    printed(await run(spec, output));
    const bytes = readFileSync(output);
    expect(await run(spec, output)).toMatchObject({ kind: 'input-error', stage: 'output', issues: [{ code: 'exists' }] });
    expect(await run(spec, path.join(at.workspace, 'baseline.json'))).toMatchObject({ kind: 'input-error', stage: 'output', issues: [{ code: 'refused-place' }] });
    expect(readFileSync(output).equals(bytes)).toBe(true);
    expect(tree(at.workspace)).toBe(before);
    const again = SCRATCH.fresh('baseline.json');
    printed(await run(spec, again));
    expect(readFileSync(again).equals(bytes)).toBe(true);
  });

  it('refuses a file that is no path, or whose requests are not those of its steps', async () => {
    const spec = chain(BOB, [FIRST, second(APP)]);
    const requests = spec['requests'] as Json[];
    const files: readonly (readonly [unknown, string])[] = [
      [{ ...spec, note: 'x' }, 'malformed-path'],
      [{ ...spec, steps: [] }, 'malformed-path'],
      [{ ...spec, requests: [requests[0], requests[0]] }, 'requests'],
      [{ ...spec, requests: [...requests.slice(0, 1), { ...requests[1], stepId: 's9' }] }, 'requests'],
    ];
    for (const [file, code] of files) {
      const output = SCRATCH.fresh('baseline.json');
      expect(await run(file, output)).toMatchObject({ kind: 'input-error', stage: 'path', issues: [{ code }] });
      expect(existsSync(output)).toBe(false);
      expect((await classifyPath({ ...at, path: saved('path.json', file), groups, evaluatorFactory: workerFactory })).kind).toBe('input-error');
    }
  });

  it('names no value of a condition, of the context or of a parameter', async () => {
    const context = [{ key: 'aws:SourceIdentity', value: { state: 'present', value: 'a-secret-person' }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }];
    const output = SCRATCH.fresh('baseline.json');
    const outcome = printed(await run(chain(BOB, [{ ...FIRST, sourceIdentity: 'a-secret-person' }, second(SOURCED, { context })]), output));
    for (const text of [readFileSync(output, 'utf8'), JSON.stringify(outcome)]) for (const value of ['a-secret-person', 'someone', 'session-s1']) expect(text).not.toContain(value);
  });

  it('is on the command line, for one workspace or for bases it only reads', async () => {
    const file = saved('path.json', chain(BOB, [FIRST, second(APP)]));
    const cli = async (...args: readonly string[]): Promise<readonly [number, string]> => {
      const out: string[] = [];
      const code = await runCli(['baseline', ...args], { out: (l) => { out.push(l); }, error: (l) => { out.push(l); } });
      return [code, out.join('\n')];
    };
    const given = ['--run', at.run, '--path', file, '--group-fixture', groups.fixture, '--group-config', groups.config];
    for (const where of ['--workspace', '--base']) {
      const [code, text] = await cli(where, at.workspace, ...given, '--output', SCRATCH.fresh('baseline.json'));
      expect(code).toBe(0);
      expect(JSON.parse(text)).toMatchObject({ result: 'baseline-written', command: 'baseline', groupEvidence: true, candidate: 'declared-1', steps: [{ stepId: 's1' }, { stepId: 's2' }], authorization: 'not-established' });
    }
    const located = ['--workspace', at.workspace];
    for (const args of [[...located, ...given], [...located, ...given.slice(2), '--output', 'x'], [...located, ...given, '--output', 'x', '--into', 'y'], [...located, ...given.slice(0, 6), '--output', 'x'], [...located, ...given, '--output', 'x', '--request', 'y']]) expect((await cli(...args))[0]).toBe(64);
    expect((await cli(...located, ...given))[1]).toContain('for baseline');
  });
});

describe('the two outcomes', () => {
  it('are apart when the verification does not support the claim of the engine', async () => {
    let calls = 0;
    // The engine is answered first; the verifier gets another answer.
    const unsteady = (deadlineMs: number): Evaluator => {
      const real = workerFactory(deadlineMs);
      return {
        evaluate: async (call) => {
          calls += 1;
          const r = await real.evaluate(call);
          return calls === 1 || r.observation.kind !== 'evaluated' ? r : { ...r, observation: { ...r.observation, decision: 'ImplicitlyDenied', grants: [] } };
        },
        dispose: () => real.dispose(),
      };
    };
    const output = SCRATCH.fresh('baseline.json');
    printed(await baseline({ ...at, path: saved('path.json', chain(BOB, [FIRST])), groups, output, evaluatorFactory: unsteady }));
    const b = BaselineResult.parse(JSON.parse(readFileSync(output, 'utf8')));
    expect([b.steps[0]?.engineOutcome, b.engineOutcome, b.steps[0]?.outcome, b.outcome]).toEqual(['VALIDATED', 'VALIDATED', 'UNKNOWN', 'UNKNOWN']);
    expect(b.steps[0]?.verificationStatus).not.toBe('VERIFIED');
  });

  it('have each reason once, and say when some do not fit', () => {
    const many = Array.from({ length: BASELINE_LIMITS.maxReasons }, (_, i) => ({ code: `r-${String(i).padStart(4, '0')}`, stage: 'input' as const }));
    expect(reasonsOf([...many, ...many])).toEqual(many);
    const cut = reasonsOf([...many, { code: 'z', stage: 'input' }]);
    expect([cut.length, cut.at(-1)]).toEqual([BASELINE_LIMITS.maxReasons, { code: 'reasons-truncated', stage: 'input' }]);
  });
});

describe('a baseline result', () => {
  let honest: BaselineResult;
  beforeAll(async () => {
    honest = await measured(chain(BOB, [FIRST, second(STRONG, byAgent)]));
  });
  it('is refused when it contradicts itself', () => {
    const step = (i: number, over: Json): Json => ({ ...honest, steps: honest.steps.map((s, k) => (k === i ? { ...s, ...over } : s)) });
    expect(BaselineResult.safeParse(honest).success).toBe(true);
    const wrong: Readonly<Record<string, unknown>> = {
      outcome: { ...honest, outcome: 'VALIDATED' },
      'outcome of the engine': { ...honest, engineOutcome: 'VALIDATED' },
      numbering: step(1, { position: 3 }),
      'not verified': step(0, { verificationStatus: 'FAILED' }),
      'a key for no condition': step(0, { dependsOn: 'aws:x' }),
      'a condition without a key': step(1, { dependsOn: null }),
      'no claim': step(0, { classificationDigest: null }),
      'a claim of nothing': { ...step(0, { classificationDigest: null, verificationStatus: null, outcome: 'UNKNOWN', reasons: [{ code: 'x', stage: 'input' }] }), outcome: 'UNKNOWN' },
      'a claim that nobody verified': { ...step(0, { verificationStatus: null, outcome: 'UNKNOWN', reasons: [{ code: 'x', stage: 'input' }] }), outcome: 'UNKNOWN' },
      'a session without a snapshot': step(1, { snapshotDigest: null }),
      'unknown for no reason': { ...step(0, { outcome: 'UNKNOWN', reasons: [] }), outcome: 'UNKNOWN' },
      'no step': { ...honest, steps: [], engineOutcome: 'UNKNOWN', outcome: 'UNKNOWN' },
      authorization: { ...honest, authorization: 'established' },
      'a field of its own': { ...honest, label: 'VALIDATED' },
      'too many steps': { ...honest, steps: Array.from({ length: BASELINE_LIMITS.maxSteps + 1 }, (_, i) => ({ ...honest.steps[0], position: i + 1 })) },
    };
    for (const [name, value] of Object.entries(wrong)) expect([name, BaselineResult.safeParse(value).success]).toEqual([name, false]);
  });
});
