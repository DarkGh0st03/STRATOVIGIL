// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Policies that name an AWS principal by its unique id, or by its name without
 * its path (M4c, MC4): the evaluator compares ARNs only, so an id that is or
 * may be the caller's, and an ARN with its name that is not its own, leave the
 * request open, for the engine and for the verifier, each with code of its
 * own. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import { evaluateRequest } from '../../src/validation/index.js';
import { MemoryStore } from '../validation/memory-store.js';
import { spec } from '../validation/support.js';
import { MEMBER, buildWorld, type PrincipalSpec } from '../validation/world.js';
import { BOB, BOB_ID, suppliedByUser } from './group-request-world.js';
import { CALLER, SESSION, TARGET, allow, asSession, deny, doc, supplied, trusts, type Case } from './request-world.js';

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

const [OWN, OTHER] = ['AROAEXAMPLEEXAMPLE01', 'AROAEXAMPLEEXAMPLE09'];
const SERVICE = doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' });
const says = (Effect: 'Allow' | 'Deny', AWS: string | readonly string[]): object => ({ Effect, Principal: { AWS }, Action: 'sts:AssumeRole' });

function setting(trust: object, uniqueId: string | undefined, session: boolean, over: Partial<PrincipalSpec> = {}): SuppliedRequestInput {
  const asked: Case = session ? asSession() : {};
  const principals: PrincipalSpec[] = [
    { arn: CALLER, type: 'role', ...(uniqueId === undefined ? {} : { uniqueId }), trust: SERVICE, inline: { ask: doc(allow()) }, boundary: null, ...over },
    { arn: TARGET, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE02', trust, boundary: null },
  ];
  return supplied({ ...asked, world: { ...asked.world, principals } }, evaluator);
}
async function exposed(input: SuppliedRequestInput) {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const OPEN = 'principal-id-not-established';

/** Each trust policy with the name of the caller in it, and the outcome when that name is an ARN or somebody else's. */
const TRUSTS = {
  'a Deny': { trust: (who: string) => doc(trusts(), says('Deny', who)), named: 'REJECTED', other: 'VALIDATED' },
  'a Deny, among others': { trust: (who: string) => doc(trusts(), says('Deny', [`arn:aws:iam::${MEMBER}:role/else`, who])), named: 'REJECTED', other: 'VALIDATED' },
  'the only grant': { trust: (who: string) => doc(says('Allow', who)), named: 'VALIDATED', other: 'REJECTED' },
} as const;

describe.each([['a role', false], ['a session, by the id of its role', true]] as const)('%s', (_who, session) => {
  it.each(Object.entries(TRUSTS))('named by its unique id in %s: nothing is concluded', async (_name, t) => {
    expect((await exposed(setting(t.trust(CALLER), OWN, session))).outcome).toBe(t.named);
    // The id of somebody else is a name like any other.
    const harmless = await exposed(setting(t.trust(OTHER), OWN, session));
    expect([harmless.outcome, harmless.verification.verificationStatus]).toEqual([t.other, 'VERIFIED']);
    for (const [id, uniqueId] of [[OWN, OWN], [OWN, undefined], [OTHER, undefined]] as const) {
      const input = setting(t.trust(id), uniqueId, session);
      const e = await exposed(input);
      expect([e.classification.engineStatus, e.outcome, e.reasons.map((r) => r.code)]).toEqual(['unknown', 'UNKNOWN', [OPEN]]);
      // The verifier finds it without the word of the engine.
      const v = await exposeClassification({ ...harmless.classification, binding: e.classification.binding }, input);
      expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => [c.id, c.status, c.detail])]).toEqual(['UNKNOWN', [['policies', 'inconclusive', 'the trust policy names a principal by a unique id that is, or may be, the one of the caller']]]);
    }
  });
});

it('accounts, ARNs, services and everyone are no unique ids, whatever is known of the caller', async () => {
  for (const AWS of [MEMBER, `arn:aws:iam::${MEMBER}:root`, '*', [CALLER, MEMBER], SESSION]) {
    const e = await exposed(setting(doc(says('Allow', AWS), { Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), undefined, true));
    expect([e.outcome, e.verification.verificationStatus]).toEqual(['VALIDATED', 'VERIFIED']);
  }
});

it('a user named by its unique id leaves the request open as well', async () => {
  const at = (who: string) => suppliedByUser({ trust: doc(trusts(), says('Deny', who)), inline: { ask: doc(allow()) } }, evaluator);
  expect((await exposed(at(BOB))).outcome).toBe('REJECTED');
  expect((await exposed(at('AIDAEXAMPLEEXAMPLE09'))).outcome).toBe('VALIDATED');
  const e = await exposed(at(BOB_ID));
  expect([e.outcome, e.reasons.map((r) => r.code)]).toEqual(['UNKNOWN', [OPEN]]);
});

it('no Deny elsewhere makes up for it', async () => {
  const e = await exposed(setting(doc(trusts(), says('Deny', OWN)), OWN, false, { inline: { ask: doc(allow()), no: doc(deny()) } }));
  expect(e.outcome).toBe('UNKNOWN');
});

describe('a resource policy of another service', () => {
  const QUEUE = `arn:aws:sqs:us-east-1:${MEMBER}:orders`;
  const send = (Effect: string, principal: object): object => ({ Effect, ...principal, Action: 'sqs:SendMessage', Resource: QUEUE });
  async function conclusion(policy: object, uniqueId: string | undefined): Promise<unknown> {
    const w = buildWorld({
      accounts: [{ id: MEMBER, membership: 'not-member' }],
      principals: [{ arn: CALLER, type: 'role', ...(uniqueId === undefined ? {} : { uniqueId }), trust: SERVICE, inline: { send: doc({ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE }) }, boundary: null }],
      resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy }],
    });
    const o = await evaluateRequest({ snapshot: w.snapshot, spec: spec({ principalArn: CALLER }), store: MemoryStore.of(w.files), evaluator });
    if (o.kind !== 'concluded') throw new Error('rejected');
    const { result, blockers } = o.conclusion;
    return [result.kind === 'conclusion' ? result.conclusion : result.code, ...blockers.map((b) => b.code)];
  }
  it('is read the same way, with Principal and with NotPrincipal', async () => {
    const account = `arn:aws:iam::${MEMBER}:root`;
    expect(await conclusion(doc(send('Deny', { Principal: { AWS: CALLER } })), OWN)).toEqual(['DENY']);
    expect(await conclusion(doc(send('Deny', { Principal: { AWS: OTHER } })), OWN)).toEqual(['ALLOW']);
    for (const id of [OWN, undefined]) {
      expect(await conclusion(doc(send('Deny', { Principal: { AWS: OWN } })), id)).toEqual(['UNKNOWN', OPEN]);
      expect(await conclusion(doc(send('Deny', { NotPrincipal: { AWS: [OWN, account] } })), id)).toEqual(['UNKNOWN', OPEN]);
    }
    expect(await conclusion(doc(send('Deny', { NotPrincipal: { AWS: [CALLER, account] } })), OWN)).toEqual(['ALLOW']);
  });
});

describe('the name of the caller with another path, or in other capitals', () => {
  const at = (path: string): string => `arn:aws:iam::${MEMBER}:role/${path}`;
  const session = (path: string): string => `arn:aws:sts::${MEMBER}:assumed-role/${path}`;
  const NOT_ITS_ARN = 'the trust policy names a principal with the name of the caller and not its ARN';
  function called(role: string, trust: object, asked: 'role' | 'session'): SuppliedRequestInput {
    const principals: PrincipalSpec[] = [
      { arn: role, type: 'role', trust: SERVICE, inline: { ask: doc(allow()) }, boundary: null },
      { arn: TARGET, type: 'role', trust, boundary: null },
    ];
    const c: Case = asked === 'role' ? { spec: { principalArn: role } } : asSession();
    return supplied({ ...c, world: { principals, ...(asked === 'role' ? {} : { sessions: [{ arn: SESSION, roleArn: role, sessionName: 'worker' }] }) } }, evaluator);
  }
  const outcomeOf = async (role: string, who: string, asked: 'role' | 'session', t: keyof typeof TRUSTS): Promise<unknown> => (await exposed(called(role, TRUSTS[t].trust(who), asked))).outcome;

  it.each([
    [at('team/app'), at('app')],
    [at('team/app'), at('other/app')],
    [at('app'), at('team/app')],
    [at('team/app'), at('team/App')],
    [at('team/app'), at('team/app').replace('arn:aws:', 'arn:aws-cn:')],
    [at('team/app'), session('App/worker')],
  ])('%s, named %s: nothing is concluded', async (role, who) => {
    for (const asked of ['role', 'session'] as const) {
      for (const t of Object.keys(TRUSTS) as (keyof typeof TRUSTS)[]) {
        expect(await outcomeOf(role, role, asked, t)).toBe(TRUSTS[t].named);
        const input = called(role, TRUSTS[t].trust(who), asked);
        const e = await exposed(input);
        expect([e.classification.engineStatus, e.outcome, e.reasons.map((r) => r.code)]).toEqual(['unknown', 'UNKNOWN', ['principal-arn-not-established']]);
        const harmless = await exposed(called(role, TRUSTS[t].trust(at('team/other')), asked));
        const v = await exposeClassification({ ...harmless.classification, binding: e.classification.binding }, input);
        expect(v.ok && [v.value.outcome, v.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => [c.id, c.status, c.detail])]).toEqual(['UNKNOWN', [['policies', 'inconclusive', NOT_ITS_ARN]]]);
      }
    }
  });
  it('another name, another account, another kind and a session of the role are read as they stand', async () => {
    const [own, elsewhere] = [at('team/app'), at('app').replace(MEMBER, '999988887777')];
    for (const who of [at('app/else'), at('team/app2'), at('team/my-app'), elsewhere, `arn:aws:iam::${MEMBER}:user/app`, session('app/other'), session('other/app')]) {
      for (const asked of ['role', 'session'] as const) {
        const e = await exposed(called(own, TRUSTS['a Deny'].trust(who), asked));
        expect([who, e.outcome, e.verification.verificationStatus]).toEqual([who, 'VALIDATED', 'VERIFIED']);
      }
    }
    expect([await outcomeOf(own, SESSION, 'session', 'a Deny'), await outcomeOf(own, SESSION, 'session', 'the only grant')]).toEqual(['REJECTED', 'VALIDATED']);
  });
  it('a user has a name as well', async () => {
    const named = (who: string) => suppliedByUser({ trust: doc(trusts(), says('Deny', who)), inline: { ask: doc(allow()) } }, evaluator);
    const input = named(BOB.replace('user/', 'user/team/'));
    const e = await exposed(input);
    expect([e.outcome, e.reasons.map((r) => r.code)]).toEqual(['UNKNOWN', ['principal-arn-not-established']]);
    const good = await exposed(named(BOB.replace('user/', 'role/')));
    expect(good.outcome).toBe('VALIDATED');
    const v = await exposeClassification({ ...good.classification, binding: e.classification.binding }, input);
    expect(v.ok && v.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)).toEqual([NOT_ITS_ARN]);
  });
});
