// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M3 review corrections (M3-R1..R3): regression tests for the seed
 * verifier. Each forgery is internally consistent and content-addressed
 * (every reference recomputed), so only the named defect remains; none may
 * produce VERIFIED. A contradiction is FAILED, an unestablished fact
 * INCONCLUSIVE.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { loadVerifyInputs, type VerifyInputs } from '../../src/application/verify.js';
import { CandidatePath, ValidationSpec, type CandidatePath as Candidate, type EvaluatorObservation, type ValidationSpec as Spec } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { verifyPath } from '../../src/verification/index.js';
import { candidateMatchesSpec } from '../../src/verification/candidate.js';
import { MANDATORY_CHECKS, mandatoryChecksOf, statusOf } from '../../src/verification/consistency.js';
import { M3_FIXTURES, SCENARIOS, fixtureCopy, ingestAndValidate, requireBuild, summaryOf, workerFactory, type FixtureEdit, type Scenario } from '../application/m3-world.js';
import { Scratch, baseline, canonical, check, forge, refOfBytes, reseal, type Baseline } from './verify-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });

const scratch = new Scratch('m3-review');
const bases = new Map<Scenario, Baseline>();
beforeAll(async () => {
  requireBuild();
  for (const s of ['t1a', 't1b', 't1d'] as const) bases.set(s, await baseline(scratch, s));
});
afterAll(() => {
  scratch.dispose();
});

const base = (s: Scenario): VerifyInputs => {
  const b = bases.get(s);
  if (b === undefined) throw new Error(`no baseline ${s}`);
  return b.inputs;
};
type Rec = { verificationStatus: string; checks: { checkId: string; status: string }[] };
const failed = (r: Rec): string[] => r.checks.filter((c) => c.status === 'fail').map((c) => c.checkId);
const inconclusive = (r: Rec): string[] => r.checks.filter((c) => c.status === 'inconclusive').map((c) => c.checkId);
type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => v as Obj;
const arr = (v: unknown): Obj[] => v as Obj[];

/** Ingest and validate an edited copy of a frozen fixture, then load what `verify` would hand to the verifier. */
async function genuine(scenario: Scenario, edit: FixtureEdit): Promise<{ label: string; inputs: VerifyInputs }> {
  const v = await ingestAndValidate(scratch, fixtureCopy(scratch, scenario, edit));
  const s = summaryOf(v.outcome);
  const store = await FsArtifactStore.open(v.workspace);
  try {
    return { label: s.engineLabel, inputs: await loadVerifyInputs(store, s.runId) };
  } finally {
    await store.dispose();
  }
}
const firstCandidate = (c: { candidates: Obj[] }): Obj => {
  const first = c.candidates[0];
  if (first === undefined) throw new Error('no candidate');
  return first;
};

// ---------------------------------------------------------------------------
describe('M3-R1: the verifier binds the ingested candidate itself', () => {
  it('baselines still verify with the candidate checks', async () => {
    for (const s of ['t1a', 't1b', 't1d'] as const) {
      const r = await check(verifyPath, base(s));
      expect(r.verificationStatus, s).toBe('VERIFIED');
      for (const id of ['candidate:records', 'candidate:membership', 'candidate:identity', 'structure:candidate', 'candidate:spec']) expect(r.checks.find((c) => c.checkId === id)?.status, `${s} ${id}`).toBe('pass');
    }
  });

  it('a consistent specification naming a candidate that was never ingested is FAILED', async () => {
    const forged = forge(base('t1a'), (a) => {
      obj(a['spec'])['candidateId'] = 't1a-not-ingested';
      obj(a['path-result'])['candidateId'] = 't1a-not-ingested';
      obj(a['certificate'])['candidateId'] = 't1a-not-ingested';
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('candidate:membership');
  });

  it('a content-addressed foreign candidate named by the run and the result is FAILED', async () => {
    const forged = forge(base('t1a'), (a) => {
      // A different candidate object (another target), stored and referenced consistently, but not the ingested one.
      const t = arr(obj(a['candidate'])['transitions'])[0];
      if (t !== undefined) obj(t['target'])['arn'] = 'arn:aws:iam::111111111111:role/t1-other';
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('candidate:identity');
  });

  it('candidate records whose bytes are not the ingested ones are FAILED', async () => {
    const inputs = base('t1d');
    const records = inputs.candidateRecords;
    if (records === null) throw new Error('no records');
    const altered = new Uint8Array(records);
    altered[altered.length - 2] = 0x20;
    const r = await check(verifyPath, inputs, { candidateRecords: altered });
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('candidate:records');
  });

  it('an ingested candidate object that is not available is INCONCLUSIVE, never VERIFIED', async () => {
    const r = await check(verifyPath, base('t1b'), { candidates: new Map() });
    expect(r.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(r)).toContain('candidate:identity');
  });

  // The documented inconsistencies (O-R1). Since the final corrections the engine rejects them at the input
  // boundary (INPUT_ERROR, nothing certified); the verifier still detects them on its own when engine and ingest
  // artefacts are forged consistently (records, candidate object, run and result all re-addressed).
  const INCONSISTENT: [string, (c: Obj) => void][] = [
    ['an assumption the certificate rests on is not declared by the candidate', (c) => (c['assumptions'] = arr(c['assumptions']).filter((x) => x['assumptionId'] !== 'A-NETWORK'))],
    ['the candidate declares no role-session capability', (c) => (obj(c['initialState'])['capabilities'] = ['other-capability'])],
    ['the initial session name differs from the candidate', (c) => (obj(c['initialState'])['abstractState'] = [{ name: 'initial-session-name', value: 'another-session' }])],
  ];

  it.each(INCONSISTENT)('genuine T1a run where %s: engine INPUT_ERROR, verifier never VERIFIED', async (_name, editCandidate) => {
    const { label, inputs } = await genuine('t1a', { candidates: (c) => { editCandidate(firstCandidate(c)); } });
    expect(label).toBe('INPUT_ERROR');
    const result = JSON.parse(Buffer.from(inputs.artefacts.get('path-result') ?? new Uint8Array()).toString('utf8')) as { certificate: unknown; blockers: { code: string }[] };
    expect(result.certificate).toBeNull();
    expect(result.blockers.map((b) => b.code)).toContain('candidate-binding');
    const r = await check(verifyPath, inputs);
    expect(r.verificationStatus).toBe('INCONCLUSIVE');
  });

  it.each(INCONSISTENT)('a consistent forgery of a VALIDATED T1a run where %s is FAILED by the verifier', async (_name, editCandidate) => {
    const r = await check(verifyPath, forgeIngestedCandidate(base('t1a'), editCandidate));
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toEqual(['candidate:spec']);
  });
});

/**
 * A forgery that edits the ingested candidate itself: new candidate object, candidate records naming it, the ingest
 * binding the verifier is given, and the validate run and result re-addressed to both. Only the candidate content
 * (and so its relation to the specification) differs from the genuine run.
 */
function forgeIngestedCandidate(inputs: VerifyInputs, edit: (c: Obj) => void): VerifyInputs {
  const records = JSON.parse(Buffer.from(inputs.candidateRecords ?? new Uint8Array()).toString('utf8')) as { records: Obj[] };
  let edited: Obj = {};
  const forged = forge(inputs, (a) => {
    edited = a['candidate'] as Obj;
    edit(edited);
  });
  const candidateBytes = canonical(edited);
  const candidateRef = refOfBytes(candidateBytes);
  const candidateId = (JSON.parse(Buffer.from(inputs.spec.bytes).toString('utf8')) as Obj)['candidateId'];
  for (const rec of records.records) if (rec['candidateId'] === candidateId) rec['canonical'] = candidateRef;
  const recordsBytes = canonical(records);
  const recordsRef = refOfBytes(recordsBytes);
  // The result binds the candidate records: re-address it and the manifest.
  const result = JSON.parse(Buffer.from(forged.artefacts.get('path-result') ?? new Uint8Array()).toString('utf8')) as Obj;
  obj(result['bindings'])['candidateRecords'] = recordsRef;
  const resultBytes = canonical(result);
  const resultRef = refOfBytes(resultBytes);
  const artefacts = new Map(forged.artefacts);
  artefacts.set('path-result', resultBytes);
  const semantic = forged.manifest.semantic;
  const manifest = reseal(forged.manifest, {
    ...semantic,
    inputs: semantic.inputs.map((i) => (i.role === 'candidate-records' ? { role: i.role, ref: recordsRef } : i)),
    outputs: semantic.outputs.map((o) => (o.role === 'path-result' ? { role: o.role, ref: resultRef } : o)),
  });
  return { ...forged, artefacts, manifest, candidateRecords: recordsBytes, ingest: { ...forged.ingest, candidateRecords: recordsRef } };
}

describe('M3-R1: candidate against specification (unit, own rules)', () => {
  const load = (s: Scenario): { c: Candidate; spec: Spec } => ({
    c: CandidatePath.parse(firstCandidate(JSON.parse(readFileSync(path.join(M3_FIXTURES, s, 'candidates.json'), 'utf8')) as { candidates: Obj[] })),
    spec: ValidationSpec.parse(JSON.parse(readFileSync(path.join(M3_FIXTURES, s, 'validation-spec.json'), 'utf8'))),
  });
  const assumptions = ['A-NETWORK', 'A-POSSESSION', 'A-S0-ATTRIBUTES'];

  it('every frozen T1 candidate matches its specification', () => {
    for (const s of SCENARIOS) {
      const { c, spec } = load(s);
      expect(candidateMatchesSpec(c, spec, assumptions).status, s).toBe('pass');
    }
  });

  const mutate = (fn: (c: Obj) => void): Candidate => {
    const c = JSON.parse(JSON.stringify(load('t1a').c)) as Obj;
    fn(c);
    return c as unknown as Candidate;
  };
  const t0 = (c: Obj): Obj => arr(c['transitions'])[0] ?? {};
  it.each<[string, (c: Obj) => void]>([
    ['foothold', (c) => (obj(obj(c['initialState'])['foothold'])['arn'] = 'arn:aws:iam::111111111111:role/x')],
    ['two transitions', (c) => (c['transitions'] = [t0(c), { ...t0(c), step: 2 }])],
    ['step', (c) => (t0(c)['step'] = 2)],
    ['family', (c) => (t0(c)['family'] = 'pass-role-run-instances')],
    ['actor', (c) => (obj(t0(c)['actor'])['arn'] = 'arn:aws:iam::111111111111:role/x')],
    ['target', (c) => (obj(t0(c)['target'])['arn'] = 'arn:aws:iam::111111111111:role/x')],
    ['parameter value', (c) => (t0(c)['parameters'] = [{ name: 'RoleSessionName', value: 't1-target-session' }, { name: 'DurationSeconds', value: '1800' }])],
    ['parameter missing', (c) => (t0(c)['parameters'] = [{ name: 'RoleSessionName', value: 't1-target-session' }])],
    ['goal', (c) => (obj(obj(c['goal'])['resource'])['arn'] = 'arn:aws:iam::111111111111:role/x')],
    ['free choice', (c) => (c['controlledParameters'] = [{ name: 'RoleSessionName', domain: ['a', 'b'] }])],
    ['service domain', (c) => (obj(c['domain'])['services'] = ['iam'])],
    ['account domain', (c) => (obj(c['domain'])['accountIds'] = ['333333333333'])],
  ])('a candidate differing in %s is a contradiction (fail)', (_name, fn) => {
    const { spec } = load('t1a');
    expect(candidateMatchesSpec(mutate(fn), spec, assumptions).status).toBe('fail');
  });

  it('abstract state the fragment does not model is INCONCLUSIVE', () => {
    const { spec } = load('t1a');
    const c = mutate((x) => (obj(x['initialState'])['abstractState'] = [{ name: 'initial-session-name', value: 't1-initial' }, { name: 'mfa-present', value: 'true' }]));
    expect(candidateMatchesSpec(c, spec, assumptions).status).toBe('inconclusive');
  });
});

// ---------------------------------------------------------------------------
describe('M3-R2: configuration, scope, counters and completeness', () => {
  const R2 = ['binding:configuration', 'result:scope', 'result:counters', 'completeness'];

  it('baselines verify with the configuration, scope, counter and completeness checks', async () => {
    for (const s of ['t1a', 't1b', 't1d'] as const) {
      const r = await check(verifyPath, base(s));
      expect(r.verificationStatus, s).toBe('VERIFIED');
      for (const id of R2) expect(r.checks.find((c) => c.checkId === id)?.status, `${s} ${id}`).toBe('pass');
    }
  });

  // Configuration: each forgery re-addresses the configuration object and reseals the manifest.
  it('a configuration naming another specification is FAILED', async () => {
    const forged = forge(base('t1a'), (a) => {
      obj(obj(a['configuration'])['spec'])['specId'] = 't1a-other-spec';
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('binding:configuration');
  });

  it('a configuration bound to another ingest run is FAILED', async () => {
    const forged = forge(base('t1b'), (a) => {
      obj(a['configuration'])['ingestRunSemantic'] = 'a'.repeat(64);
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('binding:configuration');
  });

  it('a configuration with other operative limits is INCONCLUSIVE', async () => {
    const forged = forge(base('t1d'), (a) => {
      obj(obj(a['configuration'])['limits'])['maxChecks'] = 64;
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(r)).toContain('binding:configuration');
  });

  /** A forgery whose configuration and manifest record the same edited version list. */
  const withVersions = (inputs: VerifyInputs, edit: (v: { name: string; value: string }[]) => void): VerifyInputs => {
    let versions: { name: string; value: string }[] = [];
    const forged = forge(inputs, (a) => {
      versions = obj(a['configuration'])['versions'] as { name: string; value: string }[];
      edit(versions);
    });
    return { ...forged, manifest: reseal(forged.manifest, { ...forged.manifest.semantic, versions }) };
  };

  it('configuration versions contradicting the result are FAILED', async () => {
    const forged = withVersions(base('t1a'), (v) => {
      const e = v.find((x) => x.name === 'evaluator');
      if (e !== undefined) e.value = 'other-evaluator@9.9.9';
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('binding:configuration');
  });

  it('configuration versions the verifier does not support are INCONCLUSIVE', async () => {
    for (const edit of [
      (v: { name: string; value: string }[]): void => {
        const e = v.find((x) => x.name === 'canonicalization');
        if (e !== undefined) e.value = 'other-canonicalization';
      },
      (v: { name: string; value: string }[]): void => {
        v.push({ name: 'partition-algebra', value: '0.1.0' });
      },
      (v: { name: string; value: string }[]): void => {
        v.splice(
          v.findIndex((x) => x.name === 'path-engine'),
          1,
        );
      },
    ]) {
      const r = await check(verifyPath, withVersions(base('t1b'), edit));
      expect(r.verificationStatus).toBe('INCONCLUSIVE');
      expect(inconclusive(r)).toContain('binding:configuration');
    }
  });

  it('a missing configuration is INCONCLUSIVE, never VERIFIED', async () => {
    const r = await check(verifyPath, base('t1a'), { configuration: null });
    expect(r.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(r)).toContain('binding:configuration');
  });

  // Scope: result and certificate edited together, so they agree with each other.
  const editScope = (a: Record<string, Obj>, f: (scope: Obj) => void): void => {
    f(obj(a['path-result'])['scope'] as Obj);
    f(obj(a['certificate'])['scope'] as Obj);
  };

  it('a broader scope statement is FAILED', async () => {
    const forged = forge(base('t1a'), (a) => {
      editScope(a, (scope) => (scope['statement'] = 'the goal role is reachable from the initial session'));
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
    expect(failed(r)).toContain('result:scope');
  });

  it('a dropped limitation is FAILED, also when the request conclusion drops it too', async () => {
    const drop = (scope: Obj): void => {
      scope['limitations'] = (scope['limitations'] as string[]).slice(1);
    };
    for (const withConclusion of [false, true]) {
      const forged = forge(base('t1b'), (a) => {
        editScope(a, drop);
        if (withConclusion) drop(obj(obj(a['evaluation-record'])['conclusion'])['scope'] as Obj);
      });
      const r = await check(verifyPath, forged);
      expect(r.verificationStatus, String(withConclusion)).toBe('FAILED');
      expect(failed(r)).toContain('result:scope');
    }
  });

  // Counters.
  it('counters that do not match the proof are FAILED', async () => {
    const witnessNoStep = forge(base('t1a'), (a) => {
      obj(obj(a['path-result'])['counters'])['steps'] = 0;
    });
    const refutationStep = forge(base('t1d'), (a) => {
      obj(obj(a['path-result'])['counters'])['steps'] = 1;
    });
    const noCall = forge(base('t1b'), (a) => {
      obj(obj(a['path-result'])['counters'])['evaluations'] = 0;
      obj(obj(a['evaluation-record'])['counters'])['evaluatorCalls'] = 0;
    });
    for (const forged of [witnessNoStep, refutationStep, noCall]) {
      const r = await check(verifyPath, forged);
      expect(r.verificationStatus).toBe('FAILED');
      expect(failed(r)).toContain('result:counters');
    }
  });

  it('a witness without decisive statements is FAILED', async () => {
    const forged = forge(base('t1a'), (a) => {
      obj(a['certificate'])['decisive'] = [];
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('FAILED');
  });

  // Completeness (unit): VERIFIED needs every mandatory check of the certificate kind.
  it('a missing mandatory check is INCONCLUSIVE, never VERIFIED', () => {
    const mandatory = MANDATORY_CHECKS['witness'] ?? [];
    const all = mandatory.map((checkId) => ({ checkId, status: 'pass' as const, detail: 'ok' }));
    expect(statusOf(all, mandatory).status).toBe('VERIFIED');
    for (const skipped of ['binding:configuration', 'replay', 'goal', 'conditions']) {
      const out = statusOf(
        all.filter((c) => c.checkId !== skipped),
        mandatory,
      );
      expect(out.status, skipped).toBe('INCONCLUSIVE');
      expect(out.missing).toEqual([skipped]);
    }
    expect(statusOf(all, null).status).toBe('INCONCLUSIVE');
    expect(statusOf([...all, { checkId: 'x', status: 'fail', detail: 'x' }], mandatory).status).toBe('FAILED');
    expect(statusOf([...all, { checkId: 'x', status: 'inconclusive', detail: 'x' }], mandatory).status).toBe('INCONCLUSIVE');
  });

  it('refutation kinds outside the seed have no mandatory list', async () => {
    const r = await check(verifyPath, base('t1d'));
    expect(r.verificationStatus).toBe('VERIFIED');
    const cert = JSON.parse(Buffer.from(base('t1d').artefacts.get('certificate') ?? new Uint8Array()).toString('utf8')) as Parameters<typeof mandatoryChecksOf>[0];
    expect(mandatoryChecksOf(cert)).not.toBeNull();
    if (cert.kind !== 'direct-refutation') throw new Error('t1d is a refutation');
    expect(mandatoryChecksOf({ ...cert, refutation: { ...cert.refutation, kind: 'complete-filter' } })).toBeNull();
  });
});

// ---------------------------------------------------------------------------
describe('M3-R3: the implicit refutation basis is established directly', () => {
  type Evaluated = Extract<EvaluatorObservation, { kind: 'evaluated' }>;
  /** The production worker, with its evaluated observation altered: a replay that denies for another reason. */
  const altered = (edit: (o: Evaluated) => Evaluated): Evaluator => {
    const real = workerFactory(10_000);
    return {
      async evaluate(call) {
        const run = await real.evaluate(call);
        return run.observation.kind === 'evaluated' ? { ...run, observation: edit(run.observation) } : run;
      },
      dispose: () => real.dispose(),
    };
  };
  const withEvaluator = async (evaluator: Evaluator): Promise<Rec> => {
    try {
      return await check(verifyPath, base('t1b'), { evaluator });
    } finally {
      await evaluator.dispose();
    }
  };

  it('T1b stays VERIFIED: the real replay attributes the implicit denial to the trust policy', async () => {
    const r = await check(verifyPath, base('t1b'));
    expect(r.verificationStatus).toBe('VERIFIED');
    expect(r.checks.find((c) => c.checkId === 'refutation:basis')?.status).toBe('pass');
  });

  it('a replay that denies implicitly for another reason is INCONCLUSIVE, never VERIFIED', async () => {
    for (const implicitDenials of [['identity'], ['trust:no-policy'], [], ['permissions-boundary', 'scp'], ['trust', 'identity:no-policy']]) {
      const r = await withEvaluator(altered((o) => ({ ...o, decision: 'ImplicitlyDenied', grants: [], explicitDenials: [], implicitDenials })));
      expect(r.verificationStatus, implicitDenials.join(',')).toBe('INCONCLUSIVE');
      expect(inconclusive(r), implicitDenials.join(',')).toContain('refutation:basis');
    }
  });

  it('a replay that also reports the trust class but not every denying class of the certificate is INCONCLUSIVE', async () => {
    const forged = forge(base('t1b'), (a) => {
      const ref = obj(obj(a['certificate'])['refutation']);
      ref['denyingClasses'] = ['trust', 'identity'];
    });
    const r = await check(verifyPath, forged);
    expect(r.verificationStatus).toBe('INCONCLUSIVE');
    expect(inconclusive(r)).toContain('refutation:basis');
  });

  it('a replay that reports an explicit denial or a trust grant contradicts the refutation: FAILED', async () => {
    const explicit = await withEvaluator(
      altered((o) => ({ ...o, decision: 'ImplicitlyDenied', explicitDenials: [{ policyClass: 'trust', policyName: null, level: null, statementId: null, statementIndex: 0 }] })),
    );
    expect(explicit.verificationStatus).toBe('FAILED');
    expect(failed(explicit)).toContain('refutation');
    const granted = await withEvaluator(altered((o) => ({ ...o, decision: 'ImplicitlyDenied', grants: [{ policyClass: 'trust', policyName: null, level: null, statementId: null, statementIndex: 0 }] })));
    expect(granted.verificationStatus).toBe('FAILED');
    expect(failed(granted)).toContain('refutation');
  });
});
