// SPDX-License-Identifier: AGPL-3.0-or-later
/** M3.1 path contracts: MC8a exposure, reserved CONDITIONAL, certified-label refinements, validation specification. */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { EngineLabel, ValidationSpec, VerificationStatus, exposedLabelOf } from '../../src/domain/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const specOf = (t: string): Record<string, unknown> => JSON.parse(readFileSync(path.join(root, 'test', 'fixtures', 'm3', t, 'validation-spec.json'), 'utf8')) as Record<string, unknown>;

describe('MC8a exposure', () => {
  it('never exposes REJECTED without VERIFIED, nor VALIDATED as final without VERIFIED', () => {
    for (const status of VerificationStatus.options) {
      const rejected = exposedLabelOf('REJECTED', status);
      expect(rejected.label === 'REJECTED').toBe(status === 'VERIFIED');
      const validated = exposedLabelOf('VALIDATED', status);
      if (status === 'VERIFIED') expect(validated).toEqual({ label: 'VALIDATED', provisional: false, blocker: null });
      else if (status === 'FAILED') expect(validated).toEqual({ label: 'UNKNOWN', provisional: false, blocker: 'verification-failed' });
      else expect(validated).toEqual({ label: 'VALIDATED', provisional: true, blocker: null });
    }
    expect(exposedLabelOf('REJECTED', 'PENDING').blocker).toBe('verification-pending');
    expect(exposedLabelOf('REJECTED', 'INCONCLUSIVE').blocker).toBe('verification-inconclusive');
    expect(exposedLabelOf('REJECTED', 'FAILED').blocker).toBe('verification-failed');
  });

  it('exposes UNKNOWN and INPUT_ERROR unchanged, whatever the verification status', () => {
    for (const label of ['UNKNOWN', 'INPUT_ERROR'] as const) {
      for (const status of VerificationStatus.options) expect(exposedLabelOf(label, status)).toEqual({ label, provisional: false, blocker: null });
    }
  });

  it('reserves CONDITIONAL in the label set', () => {
    expect(EngineLabel.options).toContain('CONDITIONAL');
  });
});

describe('validation specification v0.1', () => {
  it('accepts the four frozen T1 specifications', () => {
    for (const t of ['t1a', 't1b', 't1c', 't1d']) expect(ValidationSpec.safeParse(specOf(t)).success, t).toBe(true);
  });

  it('rejects unknown members, undeclared assumptions, more than one step and a second family', () => {
    const base = specOf('t1a');
    expect(ValidationSpec.safeParse({ ...base, extra: 1 }).success).toBe(false);
    expect(ValidationSpec.safeParse({ ...base, assumptions: (base['assumptions'] as unknown[]).slice(1) }).success).toBe(false);
    expect(ValidationSpec.safeParse({ ...base, bounds: { maxSteps: 2, maxEvaluations: 1, evaluationDeadlineMs: 10000 } }).success).toBe(false);
    const transition = base['transition'] as Record<string, unknown>;
    expect(ValidationSpec.safeParse({ ...base, transition: { ...transition, family: 'pass-role' } }).success).toBe(false);
    expect(ValidationSpec.safeParse({ ...base, transition: { ...transition, step: 2 } }).success).toBe(false);
  });

  it('carries no credential material: session attributes are literals, not secrets', () => {
    const session = (specOf('t1a')['initialState'] as { session: Record<string, unknown> }).session;
    expect(Object.keys(session).sort()).toEqual(['attributesAssumption', 'expiresAt', 'issuedAt', 'roleArn', 'roleUniqueId', 'sessionArn', 'sessionName', 'sessionPolicy', 'sessionTags', 'sourceIdentity']);
  });
});
