// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Post-freeze diagnostics (NOT scored, NOT part of the frozen vectors).
 *
 * Written after the first run to characterise the failures found by the frozen
 * vectors: whether a failure is fail-open or fail-closed, and whether a
 * negative control isolates the cause. Each case pins the observed behaviour,
 * so that a change is noticed. The observations are not an oracle; the AWS
 * expectation stated in each case comes from the same citations as the frozen
 * vectors.
 */
import { runSimulation, type RunSimulationResults, type Simulation } from '@actsecurity/iam-simulate';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { describe, expect, it } from 'vitest';

const A = '111111111111';
const USER = `arn:aws:iam::${A}:user/alice`;
const ROLE = `arn:aws:iam::${A}:role/AppRole`;
const SESSION = `arn:aws:sts::${A}:assumed-role/AppRole/app-session`;
const Q = `arn:aws:sqs:us-east-1:${A}:orders`;
const SEND = 'sqs:SendMessage';

function pol(...statements: Record<string, unknown>[]): unknown {
  return { Version: '2012-10-17', Statement: statements };
}

function sim(principal: string, overrides: Partial<Simulation>, context: Record<string, string | string[]> = {}): Simulation {
  return {
    request: { principal, action: SEND, resource: { resource: Q, accountId: A }, contextVariables: context },
    identityPolicies: [],
    serviceControlPolicies: [],
    resourceControlPolicies: [],
    ...overrides,
  };
}

function outcome(r: RunSimulationResults): string {
  if (r.resultType === 'error') return `Error(${r.errors.message})`;
  if (r.resultType === 'wildcard') return 'Wildcard';
  return r.result.analysis.result;
}

const record: Record<string, { awsExpectation: string; observed: string }> = {};

async function observe(id: string, awsExpectation: string, simulation: Simulation): Promise<string> {
  const observed = outcome(await runSimulation(simulation, { simulationMode: 'Strict' }));
  record[id] = { awsExpectation, observed };
  return observed;
}

const allowSend = { Sid: 'AllowSend', Effect: 'Allow', Action: SEND, Resource: Q };

describe('post-freeze diagnostics (not scored)', () => {
  it('D1: an unknown condition operator inside a Deny is silently non-matching (fail-open)', async () => {
    const observed = await observe(
      'D1',
      'invalid policy: must be reported, never evaluated (the Deny must not silently disappear)',
      sim(USER, {
        identityPolicies: [
          {
            name: 'p',
            policy: pol(allowSend, {
              Sid: 'Guard',
              Effect: 'Deny',
              Action: SEND,
              Resource: Q,
              Condition: { StringEqualsSometimes: { 'aws:PrincipalTag/team': 'blue' } },
            }),
          },
        ],
      }, { 'aws:PrincipalTag/team': 'blue' }),
    );
    expect(observed).toBe('Allowed');
  });

  it('D2: control for D1 with a valid operator denies', async () => {
    const observed = await observe(
      'D2',
      'ExplicitlyDenied (StringEquals matches)',
      sim(USER, {
        identityPolicies: [
          {
            name: 'p',
            policy: pol(allowSend, {
              Sid: 'Guard',
              Effect: 'Deny',
              Action: SEND,
              Resource: Q,
              Condition: { StringEquals: { 'aws:PrincipalTag/team': 'blue' } },
            }),
          },
        ],
      }, { 'aws:PrincipalTag/team': 'blue' }),
    );
    expect(observed).toBe('ExplicitlyDenied');
  });

  it('D3: SESS-04 control without the session policy is allowed (isolates the session policy as the cause)', async () => {
    const resourcePolicy = pol({ Sid: 'QueueAllowSession', Effect: 'Allow', Action: SEND, Resource: Q, Principal: { AWS: SESSION } });
    const withSession = await observe(
      'D3a',
      'Allowed (resource policy names the session ARN; not limited by the session policy)',
      sim(SESSION, { resourcePolicy, sessionPolicy: pol({ Effect: 'Allow', Action: 'sqs:ReceiveMessage', Resource: '*' }) }),
    );
    const withoutSession = await observe('D3b', 'Allowed', sim(SESSION, { resourcePolicy }));
    expect([withSession, withoutSession]).toEqual(['ImplicitlyDenied', 'Allowed']);
  });

  it('D4: a session-ARN grant with a session policy that does not allow, cross-checked with the role-ARN grant', async () => {
    const roleGrant = await observe(
      'D4',
      'ImplicitlyDenied (role-ARN grant is limited by the session policy, SESS-05)',
      sim(SESSION, {
        resourcePolicy: pol({ Sid: 'QueueAllowRole', Effect: 'Allow', Action: SEND, Resource: Q, Principal: { AWS: ROLE } }),
        sessionPolicy: pol({ Effect: 'Allow', Action: 'sqs:ReceiveMessage', Resource: '*' }),
      }),
    );
    expect(roleGrant).toBe('ImplicitlyDenied');
  });

  it('D5: a malformed principal of the right shape is not rejected', async () => {
    const observed = await observe(
      'D5',
      'invalid principal: must be reported',
      sim(`arn:aws:iam::${A}:usr/alice`, { identityPolicies: [{ name: 'p', policy: pol(allowSend) }] }),
    );
    expect(observed).toBe('Allowed');
  });

  it('D6: a resource-policy Deny without Principal is not rejected and silently drops out (fail-open)', async () => {
    const observed = await observe(
      'D6',
      'invalid resource policy (Principal required): must be reported',
      sim(USER, {
        identityPolicies: [{ name: 'p', policy: pol(allowSend) }],
        resourcePolicy: pol({ Sid: 'NoPrincipalDeny', Effect: 'Deny', Action: SEND, Resource: Q }),
      }),
    );
    expect(observed).toBe('Allowed');
  });

  it('writes the observations when requested', () => {
    const out = process.env['STRATOVIGIL_CONFORMANCE_OUT'];
    if (out !== undefined && out !== '') {
      mkdirSync(out, { recursive: true });
      writeFileSync(path.join(out, 'post-freeze-diagnostics.json'), `${JSON.stringify(record, null, 2)}\n`);
    }
    expect(Object.keys(record).length).toBeGreaterThan(0);
  });
});
