// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The score of a gated run (M7b; FR28, FR34, MC8b): checks that everything
 * presented belongs together, then joins labels to outcomes. A refusal has a
 * code and no number. No outcome is computed here and none is changed.
 */
import {
  SCORE_REPORT_SCHEMA,
  ScoreReport,
  type AnchorProof,
  type BenchmarkProtocol,
  type GateRecord,
  type LabelSet,
  type SealedRun,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { verifyAnchor, type AnchorIssue, type AnchoredDigests } from './anchor.js';
import { METRICS_VERSION, joinLabels, metricsOf, type DecidedScenario, type JoinIssue } from './metrics.js';
import { resourcesOf } from './resources.js';

export interface ScoreInputs {
  readonly protocol: BenchmarkProtocol;
  readonly sealed: SealedRun;
  readonly gate: GateRecord;
  readonly labels: LabelSet;
  /** Null for development data, which need no anchor and cannot pass for anything else. */
  readonly anchor: AnchorProof | null;
}
export type ScoreRefusal = { readonly code: AnchorIssue | JoinIssue['code'] | 'not-development-data' | 'run-invalid' | 'other-metrics-version' | 'other-build'; readonly message: string };
export type ScoreResult = { readonly ok: true; readonly report: ScoreReport } | { readonly ok: false; readonly issues: readonly ScoreRefusal[] };

const digest = (value: unknown): string => {
  const d = canonicalDigest(value);
  if (!d.ok) throw new Error(d.error);
  return d.value;
};
const refused = (code: ScoreRefusal['code'], message: string): ScoreResult => ({ ok: false, issues: [{ code, message }] });

/** The first reason why the documents do not belong together. */
function mismatch({ protocol, sealed, gate, labels }: ScoreInputs, digests: AnchoredDigests): ScoreRefusal | null {
  if (gate.protocolDigest !== digests.protocol || sealed.protocolDigest !== digests.protocol) return { code: 'other-protocol', message: 'the seal or the gate record is of another protocol' };
  if (gate.sealedRunDigest !== digests.sealedRun) return { code: 'other-sealed-run', message: 'the gate record is of another sealed run' };
  if (gate.scenarioSetDigest !== digests.scenarioSet || labels.scenarioSetDigest !== digests.scenarioSet) return { code: 'other-scenario-set', message: 'the labels or the gate record are of another scenario set' };
  if (digest(gate.build) !== digest(protocol.builds.classification)) return { code: 'other-build', message: 'the gate record was made by another build than that of the protocol' };
  if (protocol.metricsVersion !== METRICS_VERSION) return { code: 'other-metrics-version', message: 'the protocol fixes another version of the metrics' };
  return null;
}

/** The exit codes of a command that left its result; the second is that of a verification that failed. */
const WITH_RESULT = new Set<number | null>([0, 76]);
/** The commands of a scenario that ran and gave no result. */
const stoppedIn = (gate: GateRecord, scenarioId: string): ScoreReport['scenarios']['list'][number]['stopped'] =>
  gate.measurements.flatMap((m) => (m.scenarioId !== scenarioId || (m.ending === 'exited' && WITH_RESULT.has(m.exitCode)) ? [] : [{ repetition: m.repetition, command: m.command, path: m.path, ending: m.ending, exitCode: m.exitCode }]));

export function scoreOf(inputs: ScoreInputs): ScoreResult {
  const { protocol, sealed, gate, labels, anchor } = inputs;
  const development = labels.author === 'project-member';
  if (anchor === null && !development) return refused('not-development-data', 'labels of an independent author are scored only with an anchor');
  const digests: AnchoredDigests = { protocol: digest(protocol), scenarioSet: protocol.scenarioSetDigest, labelSet: digest(labels), sealedRun: digest(sealed), gateRecord: digest(gate) };
  const verified = anchor === null ? null : verifyAnchor(anchor, digests);
  if (verified?.ok === false) return refused(verified.code, 'the anchor does not hold');
  const other = mismatch(inputs, digests);
  if (other !== null) return { ok: false, issues: [other] };
  const { semanticDigest } = gate;
  if (gate.run.status !== 'VALID' || semanticDigest === null) return refused('run-invalid', `the gate found the run invalid: ${[...new Set(gate.run.reasons.map((r) => r.code))].join(', ')}`);

  const decided = gate.scenarios.map(({ scenarioId, evaluable, reasons, arms }): DecidedScenario =>
    evaluable && arms !== null ? { scenarioId, evaluable, arms } : { scenarioId, evaluable: false, reasons: [...new Set(reasons.map((r) => r.code))] },
  );
  const joined = joinLabels(decided, labels.labels);
  if (!joined.ok) return { ok: false, issues: joined.issues.map(({ code, scenarioId }) => ({ code, message: scenarioId })) };
  const metrics = metricsOf(joined.value);
  const standing = { status: verified === null ? 'UNANCHORED, DEVELOPMENT' : 'ANCHORED', labels: development ? 'development data, not independent' : 'declared independent, not proven' };
  const list = decided.map((s) => {
    const label = labels.labels.find((l) => l.scenarioId === s.scenarioId);
    return {
      scenarioId: s.scenarioId,
      state: !s.evaluable ? 'not-evaluable' : label?.provisional === true ? 'provisional' : 'counted',
      label: label?.label,
      dependsOn: label?.dependsOn,
      reasons: s.evaluable ? [] : s.reasons,
      stopped: stoppedIn(gate, s.scenarioId),
      arms: s.evaluable ? s.arms : null,
    };
  });
  const report = ScoreReport.parse({
    schema: SCORE_REPORT_SCHEMA,
    ...standing,
    provenance: {
      ...standing,
      protocolId: protocol.protocolId,
      protocolDigest: digests.protocol,
      scenarioSetDigest: digests.scenarioSet,
      labelSetDigest: digests.labelSet,
      sealedRunDigest: digests.sealedRun,
      gateRecordDigest: digests.gateRecord,
      runSemanticDigest: semanticDigest,
      author: labels.author,
      reviewer: labels.reviewer,
      image: protocol.image,
      build: gate.build,
      metricsVersion: metrics.version,
      repetitions: protocol.repetitions,
      anchor: anchor === null ? null : { ledger: anchor.ledger, preRunCommit: anchor.preRunCommit, postRunCommit: anchor.postRunCommit, remoteTip: anchor.remoteTip, others: verified?.others ?? [] },
    },
    summary: { ...standing, opening: metrics.opening, ...metrics.scenarios },
    arms: { sv: { ...standing, ...metrics.arms.sv }, b1: { ...standing, ...metrics.arms.b1 } },
    disagreement: { ...standing, ...metrics.disagreement },
    resources: { ...standing, environments: gate.environments, list: resourcesOf(gate.measurements) },
    scenarios: { ...standing, list },
  });
  return { ok: true, report };
}
