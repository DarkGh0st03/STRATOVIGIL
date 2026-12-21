// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Freshness of an evidence state that an adapter derived (M4a).
 *
 * An adapter output already depends on an analysis time: the normalizer and
 * the adapter judged applicability and freshness at the `analysisAsOf` of
 * their input, and recorded what did not pass as unavailable. A later
 * assessment cannot give those values back. The policy must therefore use
 * the same instant; for another one the evidence has to be normalized and
 * translated again.
 *
 * A generic evidence state does not say that an adapter derived it, so
 * `assessStateFreshness` cannot check this. `assessAdapterFreshness` takes
 * the adapter output instead of the state.
 *
 * The output is checked under its own contract: internal consistency, not
 * lineage. The result says so (`basis`). `application/adapter-freshness.ts`
 * verifies the lineage as well.
 */
import {
  GROUP_OVERLAY_ADAPTER_SCHEMA,
  M1_OVERLAY_ADAPTER_SCHEMA,
  type EvidenceState,
  type GroupOverlayAdapterOutput,
  type M1OverlayAdapterOutput,
  type StateFreshnessAssessment,
  type StateOverlay,
} from '../domain/index.js';
import { validateGroupAdapterOutput } from './group-adapter.js';
import { validateM1AdapterOutput } from './m1-adapter.js';
import { assessStateFreshness, createStateFreshnessPolicy, type StateFreshnessResult } from './state-freshness.js';

export interface AdapterFreshness {
  /** The output passed the checks of its contract; where it comes from was not verified. */
  readonly basis: 'structurally-validated';
  readonly adapter: {
    readonly contract: typeof M1_OVERLAY_ADAPTER_SCHEMA | typeof GROUP_OVERLAY_ADAPTER_SCHEMA;
    readonly artifactDigest: string;
    /** The analysis time the adapter input was normalized for. */
    readonly analysisAsOf: string;
  };
  /** The validated output, with the state and the seed overlay the assessment applies to. */
  readonly output: M1OverlayAdapterOutput | GroupOverlayAdapterOutput;
  readonly state: EvidenceState;
  readonly overlay: StateOverlay;
  readonly assessment: StateFreshnessAssessment;
}

interface Checked {
  readonly output: AdapterFreshness['output'];
  readonly contract: AdapterFreshness['adapter']['contract'];
  /** Every analysis time the output records, with where it does. */
  readonly times: readonly { readonly pointer: string; readonly asOf: string }[];
}

interface Rejected {
  readonly ok: false;
  readonly issues: readonly { readonly code: string; readonly pointer: string; readonly message: string }[];
}

const rejected = (r: Rejected): StateFreshnessResult<never> => ({
  ok: false,
  issues: r.issues.map((i) => ({ code: i.code === 'bounds' ? 'bounds' : i.code === 'unsupported' && i.pointer === '/contractVersion' ? 'unsupported-version' : 'adapter-rejected', pointer: i.pointer, message: `${i.code}: ${i.message}`.slice(0, 1024) })),
});

function checkedOutput(value: unknown): StateFreshnessResult<Checked> {
  const schema: unknown = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['schema'] : undefined;
  if (schema === M1_OVERLAY_ADAPTER_SCHEMA) {
    const o = validateM1AdapterOutput(value);
    if (!o.ok) return rejected(o);
    return { ok: true, value: { output: o.value, contract: schema, times: [{ pointer: '/input/analysisAsOf', asOf: o.value.input.analysisAsOf }] } };
  }
  if (schema === GROUP_OVERLAY_ADAPTER_SCHEMA) {
    const o = validateGroupAdapterOutput(value);
    if (!o.ok) return rejected(o);
    // The adapter requires both times to be equal; the checks of a stored output do not compare them.
    const times = [
      { pointer: '/input/group/analysisAsOf', asOf: o.value.input.group.analysisAsOf },
      { pointer: '/m1/input/analysisAsOf', asOf: o.value.m1.input.analysisAsOf },
    ];
    return { ok: true, value: { output: o.value, contract: schema, times } };
  }
  return { ok: false, issues: [{ code: 'unsupported-version', pointer: '/schema', message: `not a supported adapter output (supported: ${M1_OVERLAY_ADAPTER_SCHEMA}, ${GROUP_OVERLAY_ADAPTER_SCHEMA})` }] };
}

/**
 * Assesses the evidence state of an adapter output (v0.1 or v0.2, an
 * in-memory value). The policy must name the instant the adapter input was
 * normalized for (`analysis-time-mismatch` otherwise); its maximum ages may
 * differ from those of the normalization.
 */
export function assessAdapterFreshness(output: unknown, policy: unknown): StateFreshnessResult<AdapterFreshness> {
  const p = createStateFreshnessPolicy(policy);
  if (!p.ok) return p;
  const checked = checkedOutput(output);
  if (!checked.ok) return checked;
  const { asOf } = p.value.policy;
  const other = checked.value.times.find((t) => Date.parse(t.asOf) !== Date.parse(asOf));
  if (other !== undefined) {
    return { ok: false, issues: [{ code: 'analysis-time-mismatch', pointer: other.pointer, message: `the adapter input was normalized for ${other.asOf}, the policy is for ${asOf}; normalize and translate the evidence again for another time` }] };
  }
  const { state, overlay, artifactDigest } = checked.value.output;
  const assessment = assessStateFreshness(state, p.value.policy);
  if (!assessment.ok) return assessment;
  const adapter = Object.freeze({ contract: checked.value.contract, artifactDigest, analysisAsOf: checked.value.times[0]?.asOf ?? asOf });
  return { ok: true, value: Object.freeze({ basis: 'structurally-validated', adapter, output: checked.value.output, state, overlay, assessment: assessment.value }) };
}
