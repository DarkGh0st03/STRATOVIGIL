// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Documents of a benchmark run that never happened, about invented scenarios
 * with labels drawn for the test, and a git repository with its anchor.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { METRICS_VERSION } from '../../src/scoring/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import {
  BENCHMARK_COMMANDS,
  BENCHMARK_PROTOCOL_SCHEMA,
  BenchmarkProtocol,
  GATE_RECORD_SCHEMA,
  GateRecord,
  LABEL_SET_SCHEMA,
  LabelSet,
  POST_RUN_ENTRY_SCHEMA,
  PRE_RUN_ENTRY_SCHEMA,
  SEALED_RUN_SCHEMA,
  SealedRun,
  type AnchorProof,
  type ArmResults,
  type ExposedOutcome,
  type ScenarioLabel,
} from '../../src/domain/index.js';
import { exportAnchor } from '../../tools/ledger/export-anchor.mjs';

export const hex = (c: string): string => c.repeat(64);
export const digest = (v: unknown): string => {
  const d = canonicalDigest(v);
  if (!d.ok) throw new Error(d.error);
  return d.value;
};
const build = { product: 'p', verifierVersion: '1', lockfileSha256: hex('1'), evaluatorIntegrity: 'i', distributionSha256: hex('2') };
export type Changes = Readonly<Record<string, unknown>>;

export const protocolWith = (over: Changes = {}): BenchmarkProtocol =>
  BenchmarkProtocol.parse({
    schema: BENCHMARK_PROTOCOL_SCHEMA,
    protocolId: 'invented',
    scenarioSetDigest: hex('5'),
    image: { id: 'sha256:x', distribution: hex('3'), contentSha256: hex('4') },
    builds: { wrapper: build, classification: build },
    fragmentProfileDigest: hex('6'),
    versions: [{ name: 'v', value: '1' }],
    metricsVersion: METRICS_VERSION,
    confinement: BENCHMARK_COMMANDS.map((command) => ({ command, profileSha256: hex('7') })),
    arms: ['sv', 'b1'],
    repetitions: 3,
    provisionalLabels: 'listed-not-counted',
    measurements: 'wall-time-processor-time-peak-memory-output-bytes',
    ...over,
  });

export const armOf = (exposed: ExposedOutcome, over: Partial<ArmResults['sv']> = {}): ArmResults['sv'] => ({ exposed, engine: exposed, dependsOn: exposed === 'CONDITIONAL' ? 'aws:x' : null, unknown: exposed === 'UNKNOWN' ? ['context-gap'] : [], ...over });
export const decided = (scenarioId: string, sv: ExposedOutcome | ArmResults['sv'], b1: ExposedOutcome): Changes => {
  const arms = { sv: typeof sv === 'string' ? armOf(sv) : sv, b1: armOf(b1) };
  return { scenarioId, evaluable: true, reasons: [], moreReasons: 0, evidence: null, arms, paths: [] };
};
export const undecided = (scenarioId: string, code = 'aborted'): Changes => ({ scenarioId, evaluable: false, reasons: [{ code, kind: null, gap: null }, { code, kind: null, gap: null }], moreReasons: 0, evidence: null, arms: null, paths: [] });
export const labelled = (scenarioId: string, label: ExposedOutcome, over: Partial<ScenarioLabel> = {}): ScenarioLabel => ({ scenarioId, label, provisional: false, dependsOn: label === 'CONDITIONAL' ? 'aws:x' : null, rationaleSha256: hex('8'), sources: [], assumptions: [], ...over });

export interface Documents {
  readonly protocol: BenchmarkProtocol;
  readonly sealed: SealedRun;
  readonly gate: GateRecord;
  readonly labels: LabelSet;
}
export const SCENARIOS = [decided('a', 'VALIDATED', 'VALIDATED'), decided('b', 'REJECTED', 'VALIDATED'), decided('c', armOf('UNKNOWN', { engine: 'VALIDATED' }), 'CONDITIONAL'), undecided('d')];
export const LABELS = [labelled('a', 'VALIDATED'), labelled('b', 'REJECTED'), labelled('c', 'CONDITIONAL', { provisional: true }), labelled('d', 'UNKNOWN')];

/** Documents that belong together, with what the test changes in one of them. */
export function documents(over: { readonly protocol?: Changes; readonly sealed?: Changes; readonly gate?: Changes; readonly labels?: Changes } = {}): Documents {
  const protocol = protocolWith(over.protocol);
  const sealed = SealedRun.parse({ schema: SEALED_RUN_SCHEMA, protocolDigest: digest(protocol), files: [{ name: 'journal.json', size: 1, sha256: hex('9') }], ...over.sealed });
  const gate = GateRecord.parse({
    schema: GATE_RECORD_SCHEMA,
    protocolDigest: digest(protocol),
    sealedRunDigest: digest(sealed),
    scenarioSetDigest: protocol.scenarioSetDigest,
    build,
    run: { status: 'VALID', reasons: [], moreReasons: 0 },
    semanticDigest: hex('a'),
    scenarios: SCENARIOS,
    measurements: [],
    environments: [],
    ...over.gate,
  });
  const labels = LabelSet.parse({ schema: LABEL_SET_SCHEMA, nonce: hex('b'), scenarioSetDigest: protocol.scenarioSetDigest, author: 'project-member', reviewer: null, labels: LABELS, ...over.labels });
  return { protocol, sealed, gate, labels };
}
export const preEntry = ({ protocol, labels }: Documents): Changes => ({ schema: PRE_RUN_ENTRY_SCHEMA, protocolDigest: digest(protocol), scenarioSetDigest: protocol.scenarioSetDigest, labelSetDigest: digest(labels) });
export const postEntry = ({ sealed, gate }: Documents, preRunCommit: string): Changes => ({ schema: POST_RUN_ENTRY_SCHEMA, preRunCommit, sealedRunDigest: digest(sealed), gateRecordDigest: digest(gate) });

/** A repository with a bare remote beside it. */
export class Ledger {
  readonly directory: string;
  constructor(root: string) {
    this.directory = path.join(root, 'ledger');
    mkdirSync(this.directory, { recursive: true });
    execFileSync('git', ['init', '-q', '--bare', '-b', 'main', path.join(root, 'remote.git')]);
    this.git('init', '-q', '-b', 'main');
    this.git('remote', 'add', 'origin', path.join(root, 'remote.git'));
    this.commit({ 'README.md': 'a ledger' });
  }
  git(...args: readonly string[]): string {
    const settings = ['user.name=custodian', 'user.email=custodian@example.invalid', 'commit.gpgsign=false', 'core.autocrlf=false'].flatMap((s) => ['-c', s]);
    return execFileSync('git', ['-C', this.directory, ...settings, ...args], { stdio: ['ignore', 'pipe', 'pipe'] }).toString('utf8').trim();
  }
  /** Commits files with their text, or removes those that are null, and returns the id. */
  commit(files: Readonly<Record<string, string | null>>): string {
    for (const [name, text] of Object.entries(files)) {
      if (text === null) this.git('rm', '-q', name);
      else {
        mkdirSync(path.dirname(path.join(this.directory, name)), { recursive: true });
        writeFileSync(path.join(this.directory, name), text);
        this.git('add', name);
      }
    }
    this.git('commit', '-q', '--allow-empty', '-m', 'entry');
    return this.git('rev-parse', 'HEAD');
  }
  push(): void {
    this.git('push', '-q', '--force', 'origin', 'HEAD:main');
  }
  proof(preRun: string, postRun: string, ledger = 'first'): AnchorProof {
    return exportAnchor({ repository: this.directory, remote: 'origin', branch: 'main', ledger, preRun, postRun }) as AnchorProof;
  }
}
export const PRE = 'first/pre-run.json';
export const POST = 'first/post-run.json';
/** The two commits as a custodian makes them, and the proof. */
export function anchored(root: string, d: Documents): { readonly ledger: Ledger; readonly pre: string; readonly post: string; readonly proof: AnchorProof } {
  const ledger = new Ledger(root);
  const pre = ledger.commit({ [PRE]: JSON.stringify(preEntry(d)) });
  const post = ledger.commit({ [POST]: JSON.stringify(postEntry(d, pre)) });
  ledger.push();
  return { ledger, pre, post, proof: ledger.proof(pre, post) };
}
