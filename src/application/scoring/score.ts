// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The commands of the custodian of a benchmark (M7b; FR28, FR39, MC8b): the
 * two ledger entries and the score. This directory is the only one of the
 * application that reads labels.
 */
import { readOperatorFile } from '../../adapters/index.js';
import {
  ARTEFACT_JSON_LIMITS,
  AnchorProof,
  GateRecord,
  LabelSet,
  POST_RUN_ENTRY_SCHEMA,
  PRE_RUN_ENTRY_SCHEMA,
  PostRunEntry,
  PreRunEntry,
  type ScoreReport,
} from '../../domain/index.js';
import { decodeOrFail, readOrFail } from '../group-input.js';
import { fail } from '../path-common.js';
import type { CommandOutcome } from '../validate.js';
import { joinLabels, scoreOf } from '../../scoring/index.js';
import { partsOfBuild, readProtocol, requireSame } from '../benchmark/protocol.js';
import { commandOutcome, readSealedRun, writeDocument } from '../benchmark/results.js';
import { digestOrFail, loadScenarios } from '../benchmark/scenarios.js';

type Contract<T> = { readonly safeParse: (v: unknown) => { readonly success: true; readonly data: T } | { readonly success: false } };

/** A refusal does not repeat anything of the file: it may have labels in it. */
async function read<T>(file: string, contract: Contract<T>, stage: string): Promise<T> {
  const parsed = contract.safeParse(decodeOrFail(stage, await readOrFail(stage, readOperatorFile(file, ARTEFACT_JSON_LIMITS.maxBytes)), ARTEFACT_JSON_LIMITS));
  return parsed.success ? parsed.data : fail('input-error', stage, { code: 'malformed', message: 'the file does not have the form of its contract' });
}

/** `check-labels` command: whether labels can score a scenario set, and their digest, for whoever wrote them and is about to close them. No label is told. */
export function checkLabels(options: { readonly labels: string; readonly scenarios: string }): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const { set, setDigest } = await loadScenarios(options.scenarios);
    const labels = await read(options.labels, LabelSet, 'labels');
    if (labels.scenarioSetDigest !== setDigest) return fail('input-error', 'labels', { code: 'other-scenario-set', message: 'the labels are of another scenario set' });
    const joined = joinLabels(set.scenarios.map(({ scenarioId }) => ({ scenarioId, evaluable: false, reasons: [] })), labels.labels);
    if (!joined.ok) return fail('input-error', 'labels', ...joined.issues.slice(0, 20).map(({ code, scenarioId }) => ({ code, message: scenarioId })));
    return { result: 'label-set-usable', command: 'check-labels', scenarioSetDigest: setDigest, labelSetDigest: digestOrFail(labels, 'labels') };
  });
}

export interface PreRunOptions {
  readonly protocol: string;
  /** The labels stay closed: their author told only the digest. */
  readonly labelSetDigest: string;
  readonly output: string;
}
/** `pre-run` command: what the custodian commits before a run. */
export function preRun(options: PreRunOptions): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const protocol = await readProtocol(options.protocol);
    const entry = PreRunEntry.safeParse({ schema: PRE_RUN_ENTRY_SCHEMA, protocolDigest: digestOrFail(protocol, 'protocol'), scenarioSetDigest: protocol.scenarioSetDigest, labelSetDigest: options.labelSetDigest });
    if (!entry.success) return fail('input-error', 'label-set', { code: 'malformed', message: 'expected the digest of the label set' });
    return { result: 'entry-written', command: 'pre-run', sha256: await writeDocument(options.output, entry.data, []), entry: entry.data };
  });
}

export interface PostRunOptions {
  readonly preRunCommit: string;
  readonly sealed: string;
  readonly gate: string;
  readonly output: string;
}
/** `post-run` command: what the custodian commits after it, for an invalid run too. */
export function postRun(options: PostRunOptions): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const sealedRunDigest = digestOrFail(await readSealedRun(options.sealed), 'sealed-run');
    const gate = await read(options.gate, GateRecord, 'gate-record');
    if (gate.sealedRunDigest !== sealedRunDigest) return fail('input-error', 'gate-record', { code: 'other-sealed-run', message: 'the gate record is of another sealed run' });
    const entry = PostRunEntry.safeParse({ schema: POST_RUN_ENTRY_SCHEMA, preRunCommit: options.preRunCommit, sealedRunDigest, gateRecordDigest: digestOrFail(gate, 'gate-record') });
    if (!entry.success) return fail('input-error', 'pre-run-commit', { code: 'malformed', message: 'expected the full id of the commit before the run' });
    return { result: 'entry-written', command: 'post-run', run: gate.run.status, sha256: await writeDocument(options.output, entry.data, []), entry: entry.data };
  });
}

export interface ScoreOptions {
  readonly protocol: string;
  readonly sealed: string;
  readonly gate: string;
  readonly labels: string;
  /** The proof of the anchor; null for `--development`. */
  readonly anchor: string | null;
  readonly output: string;
}
/** `score` command: one report in a new file, or a refusal without a number. */
export async function score(options: ScoreOptions): Promise<{ readonly outcome: CommandOutcome; readonly report: ScoreReport | null }> {
  let report: ScoreReport | null = null;
  const outcome = await commandOutcome(async () => {
    const protocol = await readProtocol(options.protocol);
    const sealed = await readSealedRun(options.sealed);
    const gate = await read(options.gate, GateRecord, 'gate-record');
    const anchor = options.anchor === null ? null : await read(options.anchor, AnchorProof, 'anchor');
    const labels = await read(options.labels, LabelSet, 'labels');
    const scored = scoreOf({ protocol, sealed, gate, labels, anchor });
    if (!scored.ok) return fail('input-error', 'score', ...scored.issues.slice(0, 20));
    requireSame(protocol, await partsOfBuild());
    const sha256 = await writeDocument(options.output, scored.report, []);
    report = scored.report;
    return { result: 'score-written', command: 'score', status: report.status, sha256 };
  });
  return { outcome, report };
}
