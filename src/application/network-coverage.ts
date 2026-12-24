// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What is known, at each request of a run, of where it comes from: the network
 * path that its input declares, and the state of each network key. It is read
 * from the stored claim and decides nothing.
 *
 * Nothing is known of the keys of a claim that was not verified. That no
 * policy compares a key is said only when the claim has a conclusion, every
 * condition was read and every class of policies that may apply is complete: a
 * policy that is missing, or that the evaluator refused, may compare it.
 */
import { NETWORK_CONDITION_KEYS, type EvaluationRecord, type NetworkKeyStatus, type RequestClassification, type RequestSpec, type ResultView, type SourceCoverage } from '../domain/index.js';

type NetworkCoverage = ResultView['coverage']['network'][number];
type Declared = { readonly state: Exclude<NetworkCoverage['state'], null>; readonly assumptionId?: string };

/** Keys are compared without regard to case. */
const eachKey = (statusOf: (key: string) => NetworkKeyStatus): NetworkCoverage['keys'] => NETWORK_CONDITION_KEYS.map((key) => ({ key, status: statusOf(key.toLowerCase()) }));
const allSources = (coverage: readonly Pick<SourceCoverage, 'applicability' | 'completeness'>[]): boolean => coverage.every((c) => c.applicability === 'not-applicable' || (c.applicability === 'applicable' && c.completeness === 'complete'));

/**
 * From a classification: null when the step has none. The claim does not say
 * where the one state of a key comes from. For a request from a subnet it is
 * the evidence, unless the request declares the key as well.
 */
export function networkOfClassification(stepId: string | null, spec: Pick<RequestSpec, 'network' | 'declaredContext'> | null, c: Pick<RequestClassification, 'fixed' | 'regions' | 'coverage' | 'engineStatus'> | null, verified: boolean): NetworkCoverage {
  const declared: Declared | null = spec?.network ?? null;
  const every = c !== null && c.engineStatus !== 'unknown' && c.regions?.unread.length === 0 && allSources(c.coverage);
  const keys = eachKey((key) => {
    if (!verified) return 'unknown';
    const fixed = c?.fixed.find((f) => f.key === key);
    if (fixed !== undefined && declared?.state === 'from-vpc-subnet' && !spec?.declaredContext.some((d) => d.key.toLowerCase() === key)) return 'derived';
    if (fixed !== undefined) return fixed.states.absent ? 'absent' : 'present';
    const compared = c?.regions?.keys.find((k) => k.key === key);
    if (compared !== undefined) return compared.states.classification === 'V' ? 'declared' : 'unknown';
    return every ? 'not-referenced' : 'unknown';
  });
  return { stepId, state: declared?.state ?? null, assumptionId: declared?.assumptionId ?? null, keys };
}

/** From the evaluation of a path of one step, whose input can declare no network key: null when there is none. */
export function networkOfEvaluation(declared: Declared, record: Pick<EvaluationRecord, 'resolved' | 'conclusion'> | null, verified: boolean): NetworkCoverage {
  const result = record?.conclusion.result;
  const every = record !== null && result?.kind === 'conclusion' && result.conclusion !== 'UNKNOWN' && allSources(record.resolved.coverage);
  const keys = eachKey((key) => {
    if (!verified) return 'unknown';
    const entry = record?.resolved.context.entries.find((e) => e.key.toLowerCase() === key);
    if (entry === undefined) return every ? 'not-referenced' : 'unknown';
    if (entry.classification !== 'D') return 'unknown';
    return entry.value.state === 'known-absent' ? 'absent' : entry.value.state === 'present' ? 'present' : 'unknown';
  });
  return { stepId: null, state: declared.state, assumptionId: declared.assumptionId ?? null, keys };
}
