// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Checks the anchor of a benchmark (M7b; FR28, FR39) without git and without
 * a network. The id of every object is computed from its bytes, both ledger
 * files are reached from their commits, and the commit after the run has to
 * descend from the one before it and to be in the history of the remote tip.
 *
 * Every commit of that history is looked at, also those before the first
 * entry, so an entry that was made and replaced cannot be left out.
 *
 * It shows content and order of commits, with the strength of SHA-1. It shows
 * neither when the run was made nor that there was no other, nor that the
 * custodian was honest about the tip.
 */
import { createHash } from 'node:crypto';
import { LEDGER_FILES, PostRunEntry, PreRunEntry, SPEC_JSON_LIMITS, type AnchorProof } from '../domain/index.js';
import { decodeJson } from '../foundation/index.js';

export const ANCHOR_ISSUES = [
  /** Two objects of the proof are the same one. */
  'object-twice',
  /** An object that the chain needs is not in the proof, or has another type. */
  'object-missing',
  'object-malformed',
  /** A tree names two entries equally, so a path in it means nothing. */
  'tree-ambiguous',
  'ledger-file-missing',
  'ledger-file-malformed',
  /** The commit after the run is the one before it, or does not descend from it. */
  'wrong-order',
  /** What belongs after the run was there before it. */
  'post-run-too-early',
  /** The history has an entry of the same name before the commit that is said to make it, or beside it. */
  'used-before',
  /** An entry is not the same in another commit. */
  'entry-changed',
  /** The remote tip does not contain the commit after the run. */
  'not-on-remote',
  'other-protocol',
  'other-scenario-set',
  'other-label-set',
  'other-sealed-run',
  'other-gate-record',
] as const;
export type AnchorIssue = (typeof ANCHOR_ISSUES)[number];
export type AnchorResult = { readonly ok: true; readonly preRunCommit: string; readonly postRunCommit: string; readonly remoteTip: string; readonly others: readonly string[] } | { readonly ok: false; readonly code: AnchorIssue };

/** The documents that the anchor has to be about, by the digest of their RFC 8785 form. */
export interface AnchoredDigests {
  readonly protocol: string;
  readonly scenarioSet: string;
  readonly labelSet: string;
  readonly sealedRun: string;
  readonly gateRecord: string;
}

type ObjectType = AnchorProof['objects'][number]['type'];
interface GitObject {
  readonly type: ObjectType;
  readonly bytes: Uint8Array;
}
class Broken extends Error {
  readonly code: AnchorIssue;
  constructor(code: AnchorIssue) {
    super(code);
    this.code = code;
  }
}

export const gitObjectId = ({ type, bytes }: GitObject): string => createHash('sha1').update(`${type} ${String(bytes.byteLength)}\0`).update(bytes).digest('hex');

interface Commit {
  readonly tree: string;
  readonly parents: readonly string[];
}
/** The header of a commit: one tree, then its parents. What follows them is not read. */
function commitOf(bytes: Uint8Array): Commit {
  const [first = '', ...rest] = Buffer.from(bytes).toString('latin1').split('\n');
  const tree = /^tree ([0-9a-f]{40})$/u.exec(first)?.[1];
  if (tree === undefined) throw new Broken('object-malformed');
  const parents = [];
  for (const line of rest) {
    const parent = /^parent ([0-9a-f]{40})$/u.exec(line)?.[1];
    if (parent === undefined) break;
    parents.push(parent);
  }
  return { tree, parents };
}

interface TreeEntry {
  readonly directory: boolean;
  readonly file: boolean;
  readonly id: string;
}
function treeOf(bytes: Uint8Array): Map<string, TreeEntry> {
  const buffer = Buffer.from(bytes);
  const entries = new Map<string, TreeEntry>();
  for (let at = 0; at < buffer.length; ) {
    const zero = buffer.indexOf(0, at);
    const [mode = '', ...name] = zero < 0 ? [] : buffer.subarray(at, zero).toString('utf8').split(' ');
    if (zero < 0 || zero + 21 > buffer.length || !/^[0-7]{5,6}$/u.test(mode) || name.join(' ') === '') throw new Broken('object-malformed');
    const key = name.join(' ');
    if (entries.has(key)) throw new Broken('tree-ambiguous');
    entries.set(key, { directory: mode === '40000', file: mode === '100644', id: buffer.subarray(zero + 1, zero + 21).toString('hex') });
    at = zero + 21;
  }
  return entries;
}

class Objects {
  private readonly byId = new Map<string, GitObject>();
  constructor(proof: AnchorProof) {
    for (const { type, base64 } of proof.objects) {
      const object = { type, bytes: Buffer.from(base64, 'base64') };
      const id = gitObjectId(object);
      if (this.byId.has(id)) throw new Broken('object-twice');
      this.byId.set(id, object);
    }
  }
  read(id: string, type: ObjectType): Uint8Array {
    const object = this.byId.get(id);
    if (object?.type !== type) throw new Broken('object-missing');
    return object.bytes;
  }
  /** The id of a ledger file in a commit, or null when the commit does not have it. */
  file(commit: string, directory: string, name: string): string | null {
    const root = treeOf(this.read(commitOf(this.read(commit, 'commit')).tree, 'tree')).get(directory);
    if (root === undefined) return null;
    if (!root.directory) throw new Broken('ledger-file-malformed');
    const entry = treeOf(this.read(root.id, 'tree')).get(name);
    if (entry !== undefined && !entry.file) throw new Broken('ledger-file-malformed');
    return entry?.id ?? null;
  }
  /** Every name at the top of a commit and in its ledger directory, but the directory and its two files. */
  others(commit: string, directory: string): string[] {
    const root = treeOf(this.read(commitOf(this.read(commit, 'commit')).tree, 'tree'));
    const ledger = root.get(directory);
    const own: readonly string[] = Object.values(LEDGER_FILES);
    const inside = ledger === undefined ? [] : [...treeOf(this.read(ledger.id, 'tree')).keys()].filter((name) => !own.includes(name));
    return [...[...root.keys()].filter((name) => name !== directory), ...inside.map((name) => `${directory}/${name}`)];
  }
  /** Every commit of a history, down to those without a parent. One that is not in the proof is an error. */
  history(tip: string): string[] {
    const seen = new Set<string>();
    const pending = [tip];
    for (let id = pending.pop(); id !== undefined; id = pending.pop()) {
      if (seen.has(id)) continue;
      seen.add(id);
      pending.push(...commitOf(this.read(id, 'commit')).parents);
    }
    return [...seen];
  }
  /** Whether a commit is `ancestor` or descends from it, over the commits of the proof. */
  contains(commit: string, ancestor: string): boolean {
    const seen = new Set<string>();
    const pending = [commit];
    for (let id = pending.pop(); id !== undefined; id = pending.pop()) {
      if (id === ancestor) return true;
      if (seen.has(id) || this.byId.get(id)?.type !== 'commit') continue;
      seen.add(id);
      pending.push(...commitOf(this.read(id, 'commit')).parents);
    }
    return false;
  }
}

type Contract<T> = { readonly safeParse: (v: unknown) => { readonly success: true; readonly data: T } | { readonly success: false } };
function entryOf<T>(objects: Objects, id: string | null, contract: Contract<T>): T {
  if (id === null) throw new Broken('ledger-file-missing');
  const decoded = decodeJson(objects.read(id, 'blob'), SPEC_JSON_LIMITS);
  const parsed = contract.safeParse(decoded.ok ? decoded.value : null);
  if (!parsed.success) throw new Broken('ledger-file-malformed');
  return parsed.data;
}

function check(proof: AnchorProof, digests: AnchoredDigests): string[] {
  const objects = new Objects(proof);
  const { ledger, preRunCommit: pre, postRunCommit: post, remoteTip: tip } = proof;
  const { preRun, postRun } = LEDGER_FILES;
  const preFile = objects.file(pre, ledger, preRun);
  const before = entryOf(objects, preFile, PreRunEntry);
  if (objects.file(pre, ledger, postRun) !== null) throw new Broken('post-run-too-early');
  const postFile = objects.file(post, ledger, postRun);
  const after = entryOf(objects, postFile, PostRunEntry);
  if (pre === post || after.preRunCommit !== pre || !objects.contains(post, pre)) throw new Broken('wrong-order');
  if (!objects.contains(tip, post)) throw new Broken('not-on-remote');
  // Nothing may have been recorded under these names and replaced, whenever and on whatever branch.
  const history = objects.history(tip);
  for (const [name, file, made] of [[preRun, preFile, pre], [postRun, postFile, post]] as const) {
    if (objects.file(tip, ledger, name) !== file) throw new Broken('entry-changed');
    for (const commit of history) {
      const found = objects.file(commit, ledger, name);
      if (found === null) continue;
      if (!objects.contains(commit, made)) throw new Broken('used-before');
      if (found !== file) throw new Broken('entry-changed');
    }
  }
  if (objects.file(post, ledger, preRun) !== preFile) throw new Broken('entry-changed');
  const same: readonly (readonly [string, string, AnchorIssue])[] = [
    [before.protocolDigest, digests.protocol, 'other-protocol'],
    [before.scenarioSetDigest, digests.scenarioSet, 'other-scenario-set'],
    [before.labelSetDigest, digests.labelSet, 'other-label-set'],
    [after.sealedRunDigest, digests.sealedRun, 'other-sealed-run'],
    [after.gateRecordDigest, digests.gateRecord, 'other-gate-record'],
  ];
  for (const [recorded, now, code] of same) if (recorded !== now) throw new Broken(code);
  return [...new Set(history.flatMap((commit) => objects.others(commit, ledger)))].sort();
}

export function verifyAnchor(proof: AnchorProof, digests: AnchoredDigests): AnchorResult {
  try {
    const others = check(proof, digests);
    return { ok: true, preRunCommit: proof.preRunCommit, postRunCommit: proof.postRunCommit, remoteTip: proof.remoteTip, others };
  } catch (error) {
    if (error instanceof Broken) return { ok: false, code: error.code };
    throw error;
  }
}
